#include "capture_reader.hpp"
#include "capture_vectors.hpp"

#include "duckdb/common/compressed_file_system.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"

#include <array>
#include <cmath>
#include <cstring>
#include <limits>

namespace duckdb {
namespace {

// Bound each remote reader pin; the remaining windows are evictable in DuckDB's shared cache.
constexpr idx_t REMOTE_READ_WINDOW_SIZE = 4ULL * 1024ULL * 1024ULL;
// Local captures are traversed one record header at a time. Serving those headers from a
// window turns a read and a seek per packet into one positioned read per window.
constexpr idx_t LOCAL_READ_WINDOW_SIZE = 256ULL * 1024ULL;
// Payload gaps at or below this share pages with the headers around them, so reading
// through costs less than the syscall saved by skipping. Larger payloads are still
// skipped exactly, which keeps sparse metadata scans off the payload bytes.
constexpr idx_t LOCAL_SKIP_THRESHOLD = 4ULL * 1024ULL;
// Skipped gaps up to this size leave headers close enough that reading the whole
// file sequentially beats a disk read per header on a cold cache (measured: a
// 200,000-byte gap halves), so the kernel is asked to read ahead through them.
// Wider gaps are left to seek.
constexpr idx_t LOCAL_READAHEAD_MAX_GAP = 256ULL * 1024ULL;
constexpr idx_t MAX_CAPTURED_PACKET_SIZE = 256ULL * 1024ULL * 1024ULL;
// Packet bytes are read in steps no larger than this, so a header that lies
// about its length costs at most one step before the read hits end of file.
constexpr idx_t PACKET_READ_STEP = 1024ULL * 1024ULL;
// Interfaces per PCAPNG section. Real captures have a handful; each one costs
// memory for the rest of the section, so a file cannot add them without bound.
constexpr idx_t MAX_PCAPNG_INTERFACES = 65536;
constexpr idx_t MAX_INTERFACE_BLOCK_SIZE = 16ULL * 1024ULL * 1024ULL;
constexpr uint32_t PCAPNG_INTERFACE_DESCRIPTION = 0x00000001;
constexpr uint32_t PCAPNG_SIMPLE_PACKET = 0x00000003;
constexpr uint32_t PCAPNG_ENHANCED_PACKET = 0x00000006;

// Raised when a capture ends partway through a record, which is what a writer
// killed mid-write leaves behind. Deliberately not a std::exception: it unwinds
// to CaptureReader::Next, which turns it into a clean end-of-capture, and must
// never be swallowed by the generic error decorator there.
struct TruncatedTailSignal {};

static uint16_t ReadU16(const uint8_t *data, ByteOrder order) {
	if (order == ByteOrder::LITTLE) {
		return static_cast<uint16_t>(data[0]) | (static_cast<uint16_t>(data[1]) << 8U);
	}
	return (static_cast<uint16_t>(data[0]) << 8U) | static_cast<uint16_t>(data[1]);
}

static uint32_t ReadU32(const uint8_t *data, ByteOrder order) {
	if (order == ByteOrder::LITTLE) {
		return static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8U) |
		       (static_cast<uint32_t>(data[2]) << 16U) | (static_cast<uint32_t>(data[3]) << 24U);
	}
	return (static_cast<uint32_t>(data[0]) << 24U) | (static_cast<uint32_t>(data[1]) << 16U) |
	       (static_cast<uint32_t>(data[2]) << 8U) | static_cast<uint32_t>(data[3]);
}

static idx_t AlignTo32Bits(idx_t size) {
	return (size + 3U) & ~idx_t(3U);
}

} // namespace

PacketFilter::PacketFilter(ClientContext &context, column_t column_p, unsigned stage_p, const LogicalType &type,
                           const TableFilter &filter)
    : column(column_p), stage(stage_p) {
	BoundReferenceExpression reference(type, 0);
	expression = filter.ToExpression(reference);
	executor = make_uniq<ExpressionExecutor>(context, *expression);
	input.Initialize(context, {type});
}

bool PacketFilter::Matches(const PacketRecord &record) {
	input.Reset();
	input.SetCardinality(1);
	SetRecordValue(input.data[0], 0, column, record);
	return executor->SelectExpression(input, selected) == 1;
}

// Whether a record passes every filter that applies at stage.
bool FiltersMatch(vector<unique_ptr<PacketFilter>> *filters, const PacketRecord &record, unsigned stage) {
	PQ_ASSERT(filters != nullptr); // a filtered stage implies installed filters
	for (auto &filter : *filters) {
		if (filter->stage == stage && !filter->Matches(record)) {
			return false;
		}
	}
	return true;
}

double CaptureScanProgress(ClientContext &, const FunctionData *, const GlobalTableFunctionState *state) {
	return state ? static_cast<const CaptureGlobalState &>(*state).progress.Percentage() : -1;
}

CaptureReader::CaptureReader(ClientContext &context, const OpenFileInfo &file_p, const CaptureScanOptions &options_p,
                             CaptureProgress *progress_p, idx_t file_index)
    : file(file_p), context(context), fs(FileSystem::GetFileSystem(context)), options(options_p),
      progress(progress_p && progress_p->Enabled() ? progress_p : nullptr) {
	const auto resolved = ResolveCaptureCompression(file.path, options.compression);
	const bool compressed = resolved != FileCompressionType::UNCOMPRESSED;
	if (FileSystem::IsRemoteFile(file.path) && !options.inventory_scan && !compressed) {
		caching_fs = make_uniq<CachingFileSystem>(fs, *context.db);
		// The window already supplies read-ahead; avoid a second HTTP read buffer.
		cached_handle =
		    caching_fs->OpenFile(context, file, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	} else if (compressed) {
		// CompressedFile reads sequentially in 32 KiB chunks, so omit DIRECT_IO
		// to let remote filesystems keep their read-ahead buffer active.
		FileOpenFlags open_flags = FileFlags::FILE_FLAGS_READ;
		open_flags.SetCompression(resolved);
		handle = fs.OpenFile(file, open_flags);
	} else {
		handle = fs.OpenFile(file, options.inventory_scan && FileSystem::IsRemoteFile(file.path)
		                               ? FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO
		                               : FileFlags::FILE_FLAGS_READ);
	}
	auto &raw_handle = RawHandle();
	if (raw_handle.CanSeek() && !raw_handle.IsPipe()) {
		const auto size = fs.GetFileSize(raw_handle);
		if (size >= 0) {
			seekable_size = static_cast<uint64_t>(size);
			can_skip_by_seek = true;
		}
	}
	buffer_locally = can_skip_by_seek && !cached_handle && !FileSystem::IsRemoteFile(file.path);
	if (progress) {
		progress->CheckSize(file_index, can_skip_by_seek, seekable_size);
	}
	if (options.inventory_scan) {
		inventory_before = ReadCaptureIdentity(fs, IdentityHandle());
	}
	Initialize();
}

bool CaptureReader::Next(PacketRecord &record) {
	try {
		const bool found = format == CaptureFormat::PCAP ? NextPcap(record) : NextPcapNg(record);
		if (found) {
			++complete_records;
		}
		if (!found && progress && progress->Enabled()) {
			PublishProgress(true);
			progress->CompleteFile();
		}
		return found;
	} catch (const TruncatedTailSignal &) {
		// Stop at the last complete packet. Reported through
		// SawTruncatedTail so capture_inventory can surface it rather than
		// the caller silently receiving a short scan.
		if (progress && progress->Enabled()) {
			PublishProgress(true);
			progress->CompleteFile();
		}
		return false;
	} catch (const packetquapture::AssertionFailure &) {
		// A bug, not a capture error: it keeps its own message and type so no
		// handler further up mistakes it for a bad file.
		throw;
	} catch (const std::exception &exception) {
		ErrorData error(exception);
		if (error.Type() == ExceptionType::INTERRUPT) {
			throw;
		}
		error.Throw(StringUtil::Format("Capture '%s', packet cursor %llu, byte cursor %llu: ", file.path,
		                               packet_number, position));
	}
}

CaptureIdentity CaptureReader::InventoryAfter() {
	return ReadCaptureIdentity(fs, IdentityHandle());
}
// True when the capture ended partway through a record.

void CaptureReader::PublishProgress(bool force) {
	if (progress && progress->Enabled() && (force || position - published_position >= 64 * 1024)) {
		progress->Advance(position - published_position);
		published_position = position;
	}
}

FileHandle &CaptureReader::RawHandle() {
	return cached_handle ? cached_handle->GetFileHandle() : *handle;
}

// CompressedFileSystem does not forward identity metadata (mtime, ETag,
// backend name), so unwrap to the underlying handle for inventory checks.
FileHandle &CaptureReader::IdentityHandle() {
	auto &raw = RawHandle();
	if (raw.GetFileCompressionType() != FileCompressionType::UNCOMPRESSED) {
		if (auto *compressed_file = dynamic_cast<CompressedFile *>(&raw)) {
			PQ_ASSERT(compressed_file->child_handle != nullptr);
			return *compressed_file->child_handle;
		}
	}
	return raw;
}

// Explicit offsets keep parser skips independent of the underlying handle cursor.
// Hold the pin until copying is complete, and release it before allocating another.
idx_t CaptureReader::ReadRemoteWindow(void *buffer, idx_t length, uint64_t offset) {
	if (offset >= seekable_size) {
		return 0;
	}
	if (!window.IsValid() || offset < window_start || offset - window_start >= window_length) {
		window.Destroy();
		window_data = nullptr;
		window_start = offset - offset % REMOTE_READ_WINDOW_SIZE;
		window_length = MinValue<idx_t>(REMOTE_READ_WINDOW_SIZE, seekable_size - window_start);
		window = cached_handle->Read(window_data, window_length, window_start);
	}
	const auto within_window = offset - window_start;
	PQ_ASSERT(within_window < window_length);
	const auto count = MinValue<idx_t>(length, window_length - within_window);
	memcpy(buffer, window_data + within_window, count);
	return count;
}

// Positioned reads keep the window independent of the handle cursor, so a skipped
// payload costs no syscall at all: only `position` moves.
idx_t CaptureReader::ReadLocalWindow(void *buffer, idx_t length, uint64_t offset) {
	if (offset >= seekable_size) {
		return 0;
	}
	if (!window_worthwhile) {
		// Sparse traversal, and every scan until a small gap proves otherwise. Reading
		// through the handle cursor keeps the kernel's sequential readahead engaged:
		// positioned reads at a header-sized stride measured materially slower, and
		// filling a window here would read payload bytes this scan never wants.
		return NumericCast<idx_t>(RawHandle().Read(buffer, length));
	}
	const bool cached = local_length > 0 && offset >= local_start && offset - local_start < local_length;
	if (!cached) {
		if (length >= LOCAL_READ_WINDOW_SIZE) {
			const auto direct = MinValue<idx_t>(length, seekable_size - offset);
			fs.Read(*handle, buffer, NumericCast<int64_t>(direct), offset);
			return direct;
		}
		if (!local_window) {
			local_window = make_unsafe_uniq_array<data_t>(LOCAL_READ_WINDOW_SIZE);
		}
		local_start = offset;
		local_length = MinValue<idx_t>(LOCAL_READ_WINDOW_SIZE, seekable_size - offset);
		fs.Read(*handle, local_window.get(), NumericCast<int64_t>(local_length), local_start);
	}
	const auto within_window = offset - local_start;
	PQ_ASSERT(within_window < local_length);
	PQ_ASSERT(local_length <= LOCAL_READ_WINDOW_SIZE);
	const auto count = MinValue<idx_t>(length, local_length - within_window);
	memcpy(buffer, local_window.get() + within_window, count);
	return count;
}

void CaptureReader::Initialize() {
	std::array<uint8_t, 4> magic {};
	if (!ReadMaybe(magic.data(), magic.size())) {
		// ReadMaybe no longer throws on a short read, so separate a file
		// that stops inside its magic number from one with no bytes at all.
		if (truncated_tail) {
			throw IOException("Capture file '%s' ends inside its magic number", file.path);
		}
		throw IOException("Capture file '%s' is empty", file.path);
	}
	if (magic == std::array<uint8_t, 4> {0xD4, 0xC3, 0xB2, 0xA1}) {
		InitializePcap(ByteOrder::LITTLE, false);
	} else if (magic == std::array<uint8_t, 4> {0xA1, 0xB2, 0xC3, 0xD4}) {
		InitializePcap(ByteOrder::BIG, false);
	} else if (magic == std::array<uint8_t, 4> {0x4D, 0x3C, 0xB2, 0xA1}) {
		InitializePcap(ByteOrder::LITTLE, true);
	} else if (magic == std::array<uint8_t, 4> {0xA1, 0xB2, 0x3C, 0x4D}) {
		InitializePcap(ByteOrder::BIG, true);
	} else if (magic == std::array<uint8_t, 4> {0x0A, 0x0D, 0x0D, 0x0A}) {
		format = CaptureFormat::PCAPNG;
		ReadInitialSectionHeader();
	} else {
		throw InvalidInputException("File '%s' is not a PCAP or PCAPNG capture", file.path);
	}
	header_complete = true;
}

void CaptureReader::InitializePcap(ByteOrder order_p, bool nanosecond_timestamps_p) {
	format = CaptureFormat::PCAP;
	order = order_p;
	nanosecond_timestamps = nanosecond_timestamps_p;
	std::array<uint8_t, 20> header {};
	ReadExact(header.data(), header.size(), "PCAP global header");
	const auto major_version = ReadU16(header.data(), order);
	if (major_version != 2) {
		throw InvalidInputException("Unsupported PCAP version %d in '%s'", major_version, file.path);
	}
	pcap_link_type = ReadU32(header.data() + 16, order);
	if (options.inventory_scan) {
		inventory_links.insert(pcap_link_type);
	}
}

void CaptureReader::ReadInitialSectionHeader() {
	std::array<uint8_t, 8> prefix {};
	ReadExact(prefix.data(), prefix.size(), "PCAPNG section header");
	SetPcapNgByteOrder(prefix.data() + 4);
	const auto block_length = ReadU32(prefix.data(), order);
	FinishSectionHeader(block_length);
}

void CaptureReader::ReadSectionHeaderAfterHeader(const std::array<uint8_t, 8> &header) {
	std::array<uint8_t, 4> byte_order_magic {};
	ReadExact(byte_order_magic.data(), byte_order_magic.size(), "PCAPNG section header");
	SetPcapNgByteOrder(byte_order_magic.data());
	const auto block_length = ReadU32(header.data() + 4, order);
	FinishSectionHeader(block_length);
}

void CaptureReader::SetPcapNgByteOrder(const uint8_t *magic) {
	if (std::memcmp(magic, "\x4d\x3c\x2b\x1a", 4) == 0) {
		order = ByteOrder::LITTLE;
	} else if (std::memcmp(magic, "\x1a\x2b\x3c\x4d", 4) == 0) {
		order = ByteOrder::BIG;
	} else {
		throw InvalidInputException("Invalid PCAPNG byte-order magic in '%s'", file.path);
	}
}

void CaptureReader::FinishSectionHeader(uint32_t block_length) {
	ValidateBlockLength(block_length, 28, "section header");
	std::array<uint8_t, 12> fixed {};
	ReadExact(fixed.data(), fixed.size(), "PCAPNG section header");
	Skip(block_length - 28, "PCAPNG section options");
	ReadAndValidateTrailer(block_length);
	const auto major_version = ReadU16(fixed.data(), order);
	if (major_version != 1) {
		throw InvalidInputException("Unsupported PCAPNG version %d in '%s'", major_version, file.path);
	}
	interfaces.clear();
	section_number++;
}

bool CaptureReader::NextPcap(PacketRecord &record) {
	std::array<uint8_t, 16> header {};
	if (!ReadMaybe(header.data(), header.size())) {
		if (truncated_tail) {
			EndOfRecord("packet header");
		}
		return false;
	}
	const auto seconds = ReadU32(header.data(), order);
	const auto fractional = ReadU32(header.data() + 4, order);
	const auto captured_length = ReadU32(header.data() + 8, order);
	const auto original_length = ReadU32(header.data() + 12, order);
	ValidatePacketLength(captured_length);

	ResetRecord(record);
	record.filename = file.path;
	record.packet_number = ++packet_number;
	record.has_timestamp = true;
	record.timestamp = TimestampFromParts(seconds, fractional, nanosecond_timestamps ? 1000000000.0L : 1000000.0L);
	record.captured_length = captured_length;
	record.original_length = original_length;
	record.link_type = pcap_link_type;
	record.packet_offset = position;
	record.format = CaptureFormat::PCAP;
	record.section_number = 1;
	ReadPacketData(record, captured_length);
	return true;
}

// Each pass consumes a block of at least 12 bytes (a section header 28) or
// returns, so the loop is bounded by the file's size over 12.
bool CaptureReader::NextPcapNg(PacketRecord &record) {
	while (true) {
		std::array<uint8_t, 8> header {};
		if (!ReadMaybe(header.data(), header.size())) {
			if (truncated_tail) {
				EndOfRecord("PCAPNG block header");
			}
			return false;
		}
		if (std::memcmp(header.data(), "\x0a\x0d\x0d\x0a", 4) == 0) {
			ReadSectionHeaderAfterHeader(header);
			continue;
		}
		const auto block_type = ReadU32(header.data(), order);
		const auto block_length = ReadU32(header.data() + 4, order);
		ValidateBlockLength(block_length, 12, "block");
		if (block_type == PCAPNG_INTERFACE_DESCRIPTION) {
			ReadInterfaceDescription(block_length);
			continue;
		}
		if (block_type == PCAPNG_ENHANCED_PACKET) {
			ReadEnhancedPacket(block_length, record);
			return true;
		}
		if (block_type == PCAPNG_SIMPLE_PACKET) {
			ReadSimplePacket(block_length, record);
			return true;
		}
		Skip(block_length - 12, "PCAPNG block body");
		ReadAndValidateTrailer(block_length);
	}
}

void CaptureReader::ReadInterfaceDescription(uint32_t block_length) {
	const idx_t body_size = block_length - 12;
	if (body_size < 8 || body_size > MAX_INTERFACE_BLOCK_SIZE) {
		throw InvalidInputException("Invalid PCAPNG interface block length %d in '%s'", block_length, file.path);
	}
	vector<uint8_t> body(body_size);
	ReadExact(body.data(), body.size(), "PCAPNG interface block");
	ReadAndValidateTrailer(block_length);

	PcapNgInterface interface;
	interface.link_type = ReadU16(body.data(), order);
	interface.snap_length = ReadU32(body.data() + 4, order);
	idx_t offset = 8;
	while (offset + 4 <= body.size()) {
		const auto option_code = ReadU16(body.data() + offset, order);
		const auto option_length = ReadU16(body.data() + offset + 2, order);
		offset += 4;
		if (option_code == 0) {
			break;
		}
		const auto padded_length = AlignTo32Bits(option_length);
		if (offset + padded_length > body.size()) {
			throw InvalidInputException("Invalid PCAPNG interface option in '%s'", file.path);
		}
		if (option_code == 9 && option_length == 1) {
			const auto resolution = body[offset];
			if ((resolution & 0x80U) != 0) {
				interface.ticks_per_second = std::pow(2.0L, static_cast<int>(resolution & 0x7FU));
			} else {
				interface.ticks_per_second = std::pow(10.0L, static_cast<int>(resolution));
			}
		}
		offset += padded_length;
	}
	// Bound interface metadata independently of capture size, for every scan: a
	// file of nothing but interface blocks would otherwise grow this list by one
	// entry per 20 bytes. No real capture comes near the cap.
	if (interfaces.size() >= MAX_PCAPNG_INTERFACES) {
		throw InvalidInputException("Capture exceeds %d PCAPNG interfaces per section in '%s'",
		                            MAX_PCAPNG_INTERFACES, file.path);
	}
	interfaces.push_back(interface);
	if (options.inventory_scan) {
		inventory_links.insert(interface.link_type);
	}
}

void CaptureReader::ReadEnhancedPacket(uint32_t block_length, PacketRecord &record) {
	const idx_t body_size = block_length - 12;
	if (body_size < 20) {
		throw InvalidInputException("Invalid PCAPNG enhanced packet block in '%s'", file.path);
	}
	std::array<uint8_t, 20> body_prefix {};
	ReadExact(body_prefix.data(), body_prefix.size(), "PCAPNG enhanced packet block");
	const auto interface_id = ReadU32(body_prefix.data(), order);
	if (interface_id >= interfaces.size()) {
		throw InvalidInputException("PCAPNG packet references missing interface %d in '%s'", interface_id, file.path);
	}
	const auto captured_length = ReadU32(body_prefix.data() + 12, order);
	const auto original_length = ReadU32(body_prefix.data() + 16, order);
	ValidatePacketLength(captured_length);
	const auto padded_length = AlignTo32Bits(captured_length);
	if (20 + padded_length > body_size) {
		throw InvalidInputException("Truncated PCAPNG packet in '%s'", file.path);
	}

	ResetRecord(record);
	record.filename = file.path;
	record.packet_number = ++packet_number;
	record.has_timestamp = true;
	const uint64_t timestamp_ticks = (static_cast<uint64_t>(ReadU32(body_prefix.data() + 4, order)) << 32U) |
	                                 ReadU32(body_prefix.data() + 8, order);
	record.timestamp = TimestampFromTicks(timestamp_ticks, interfaces[interface_id].ticks_per_second);
	record.captured_length = captured_length;
	record.original_length = original_length;
	record.link_type = interfaces[interface_id].link_type;
	record.interface_id = interface_id;
	record.packet_offset = position;
	record.format = CaptureFormat::PCAPNG;
	record.section_number = section_number;
	ReadPacketData(record, captured_length);
	Skip(padded_length - captured_length, "PCAPNG packet padding");
	Skip(body_size - 20 - padded_length, "PCAPNG packet options");
	ReadAndValidateTrailer(block_length);
}

void CaptureReader::ReadSimplePacket(uint32_t block_length, PacketRecord &record) {
	const idx_t body_size = block_length - 12;
	if (body_size < 4 || interfaces.empty()) {
		throw InvalidInputException("Invalid PCAPNG simple packet block in '%s'", file.path);
	}
	std::array<uint8_t, 4> prefix {};
	ReadExact(prefix.data(), prefix.size(), "PCAPNG simple packet block");
	const auto original_length = ReadU32(prefix.data(), order);
	const auto available = body_size - 4;
	// A simple packet block records no captured length: it is the original
	// length cut to the interface's snap length, where 0 means no limit.
	const auto snap_length = interfaces[0].snap_length == 0 ? original_length : interfaces[0].snap_length;
	const auto captured_length = static_cast<uint32_t>(MinValue<idx_t>(original_length, snap_length));
	ValidatePacketLength(captured_length);
	if (AlignTo32Bits(captured_length) > available) {
		throw InvalidInputException("Truncated PCAPNG simple packet in '%s'", file.path);
	}

	ResetRecord(record);
	record.filename = file.path;
	record.packet_number = ++packet_number;
	record.captured_length = captured_length;
	record.original_length = original_length;
	record.link_type = interfaces[0].link_type;
	record.packet_offset = position;
	record.format = CaptureFormat::PCAPNG;
	record.section_number = section_number;
	ReadPacketData(record, captured_length);
	Skip(available - captured_length, "PCAPNG simple packet padding");
	ReadAndValidateTrailer(block_length);
}

// Clears a record for the next packet but keeps its buffers' capacity: one
// record is reused for a whole scan, so a packet costs no allocation once
// the buffers have grown to the capture's largest packet.
void CaptureReader::ResetRecord(PacketRecord &record) {
	record.filename.clear();
	record.packet_data.clear();
	record.transport_data.clear();
	record.packet_number = 0;
	record.has_timestamp = false;
	record.timestamp = timestamp_t();
	record.captured_length = record.original_length = record.link_type = record.interface_id = 0;
	record.packet_offset = 0;
	record.format = CaptureFormat::PCAP;
	record.section_number = 0;
	record.decoded = packetquapture::DecodedPacket();
	record.dns = packetquapture::DnsMessage();
	record.tls = packetquapture::TlsRecord();
	record.selected = true;
}

// The bytes of one packet record, read only as far as some consumer asks.
class CaptureReader::PacketPrefix : public packetquapture::PacketSource {
public:
	PacketPrefix(CaptureReader &reader_p, idx_t length_p, vector<uint8_t> &bytes_p)
	    : reader(reader_p), length(length_p), bytes(bytes_p) {
		bytes.clear();
	}
	size_t Size() const override {
		return length;
	}
	// Grows in steps of at most PACKET_READ_STEP, so on a stream whose size
	// is unknown a header claiming a huge packet costs one step of memory
	// past the end of the file, not the whole claimed length.
	const uint8_t *ReadPrefix(size_t requested) override {
		PQ_ASSERT(requested <= length);
		while (bytes.size() < requested) {
			const auto previous = bytes.size();
			const auto step = MinValue<idx_t>(requested - previous, PACKET_READ_STEP);
			bytes.resize(previous + step);
			reader.ReadExact(bytes.data() + previous, step, "packet header");
		}
		return bytes.data();
	}
	// The rest of the record, after whatever the decoders read.
	idx_t Unread() const {
		PQ_ASSERT(bytes.size() <= length);
		return length - bytes.size();
	}
	const vector<uint8_t> &Bytes() const {
		return bytes;
	}

private:
	CaptureReader &reader;
	idx_t length;
	vector<uint8_t> &bytes;
};

// Whether the record passes the filters pushed down to stage; one that fails
// is deselected, and the caller skips the rest of its bytes.
bool CaptureReader::Accept(PacketRecord &record, unsigned stage) const {
	if (options.filter_stages[stage] && !FiltersMatch(options.filters, record, stage)) {
		record.selected = false;
		return false;
	}
	return true;
}

// read_dns parses one message per packet. Over TCP that is the RFC 1035 4.2.2
// framing with exactly one whole message in the segment; reassembled
// messages are read_dns_messages' job.
void CaptureReader::DecodeDnsPayload(PacketRecord &record, const uint8_t *bytes) {
	const auto &packet = record.decoded;
	const auto *message = bytes + packet.payload_offset;
	auto message_length = packet.payload_length;
	if (packet.tcp) {
		if (message_length < 2 || ReadU16(message, ByteOrder::BIG) != message_length - 2) {
			record.dns.error = "TCP DNS requires exactly one complete length-prefixed message per packet";
			return;
		}
		message += 2;
		message_length -= 2;
	} else if (message_length != packet.udp_length - 8U) {
		record.dns.error = "truncated UDP DNS payload";
		return;
	}
	record.dns = packetquapture::DecodeDns(message, message_length);
}

// Reads the stages a scan needs, stopping at the first filter that rejects the
// packet, so a filtered scan reads and decodes no more than the filter needs.
// Each filtered decode depth decodes again from the link layer: the decoder
// keeps no state between depths, and the prefix bytes are already in memory.
void CaptureReader::ReadPacketData(PacketRecord &record, idx_t length) {
	// Checked before any read: a header claiming more bytes than the file has
	// left is a truncated record, reported without first allocating for it.
	RequireAvailable(length, "packet data");
	PacketPrefix source(*this, length, packet_prefix);
	if (!Accept(record, STAGE_PACKET)) {
		Skip(length, "packet data");
		return;
	}
	const auto max_depth = static_cast<unsigned>(options.decode_depth);
	for (unsigned stage = 1; stage <= max_depth; ++stage) {
		if (stage != max_depth && !options.filter_stages[stage]) {
			continue;
		}
		record.decoded =
		    packetquapture::DecodePacket(source, record.link_type, static_cast<packetquapture::DecodeDepth>(stage));
		if (!Accept(record, stage)) {
			Skip(source.Unread(), "packet data");
			return;
		}
	}
	const auto &packet = record.decoded;
	if (options.reassemble_dns || options.reassemble_tcp) {
		// TCP reassembly takes every TCP segment; DNS reassembly also takes UDP
		// on port 53, which it passes through as single datagrams.
		if (!packet.transport ||
		    (options.reassemble_tcp ? !packet.tcp : (packet.src_port != 53 && packet.dst_port != 53))) {
			record.selected = false;
		} else if (packet.payload_length > 0) {
			const auto *bytes = source.ReadPrefix(packet.payload_offset + packet.payload_length);
			record.transport_data.assign(bytes + packet.payload_offset,
			                             bytes + packet.payload_offset + packet.payload_length);
		}
		Skip(source.Unread(), "packet data");
		return;
	}
	if (options.dns_scan) {
		if (!packet.transport || (packet.src_port != 53 && packet.dst_port != 53) || packet.payload_length == 0) {
			record.selected = false;
			Skip(source.Unread(), "packet data");
			return;
		}
		if (options.decode_dns) {
			DecodeDnsPayload(record, source.ReadPrefix(packet.payload_offset + packet.payload_length));
		}
		if (!Accept(record, STAGE_DNS)) {
			Skip(source.Unread(), "packet data");
			return;
		}
	}
	if (options.decode_tls) {
		// TLS runs over TCP; DTLS frames differently and is not parsed here.
		if (packet.transport && packet.tcp && packet.payload_length > 0) {
			const auto *bytes = source.ReadPrefix(packet.payload_offset + packet.payload_length);
			record.tls = packetquapture::DecodeTlsRecord(bytes + packet.payload_offset, packet.payload_length);
		}
		if (!Accept(record, STAGE_TLS)) {
			Skip(source.Unread(), "packet data");
			return;
		}
	}
	if (options.materialize_packet_data) {
		source.ReadPrefix(length);
		record.packet_data.assign(source.Bytes().begin(), source.Bytes().end());
		Accept(record, STAGE_PACKET_DATA);
	} else {
		Skip(source.Unread(), "packet data");
	}
}

timestamp_t CaptureReader::TimestampFromParts(uint64_t seconds, uint64_t fraction, long double ticks_per_second) const {
	const long double micros = static_cast<long double>(seconds) * 1000000.0L +
	                           static_cast<long double>(fraction) * 1000000.0L / ticks_per_second;
	return CheckedTimestamp(micros);
}

timestamp_t CaptureReader::TimestampFromTicks(uint64_t ticks, long double ticks_per_second) const {
	if (ticks_per_second <= 0 || !std::isfinite(ticks_per_second)) {
		throw InvalidInputException("Invalid PCAPNG timestamp resolution in '%s'", file.path);
	}
	return CheckedTimestamp(static_cast<long double>(ticks) * 1000000.0L / ticks_per_second);
}

// The bound is written as 2^63 rather than converted from INT64_MAX, which
// rounds up to 2^63 where long double is double and so would let 2^63 through
// to an undefined cast. INT64_MAX itself is DuckDB's infinity, so the largest
// finite timestamp is one below it.
timestamp_t CaptureReader::CheckedTimestamp(long double micros) const {
	if (!std::isfinite(micros) || micros >= 9223372036854775808.0L) {
		throw InvalidInputException("Packet timestamp is out of range in '%s'", file.path);
	}
	const auto value = static_cast<int64_t>(micros);
	if (value == NumericLimits<int64_t>::Maximum()) {
		throw InvalidInputException("Packet timestamp is out of range in '%s'", file.path);
	}
	return Timestamp::FromEpochMicroSeconds(value);
}

void CaptureReader::ValidatePacketLength(uint32_t length) const {
	if (length > MAX_CAPTURED_PACKET_SIZE) {
		throw InvalidInputException("Captured packet length %d exceeds PacketQuapture's safety limit in '%s'",
		                            length, file.path);
	}
}

void CaptureReader::ValidateBlockLength(uint32_t length, uint32_t minimum, const char *description) const {
	if (length < minimum || (length % 4) != 0) {
		throw InvalidInputException("Invalid PCAPNG %s length %d in '%s'", description, length, file.path);
	}
}

void CaptureReader::ValidateTrailer(const uint8_t *trailer, uint32_t expected_length) const {
	if (ReadU32(trailer, order) != expected_length) {
		throw InvalidInputException("PCAPNG block length mismatch in '%s'", file.path);
	}
}

void CaptureReader::ReadAndValidateTrailer(uint32_t expected_length) {
	std::array<uint8_t, 4> trailer {};
	ReadExact(trailer.data(), trailer.size(), "PCAPNG block trailer");
	ValidateTrailer(trailer.data(), expected_length);
}

bool CaptureReader::ReadMaybe(void *buffer, idx_t length) {
	idx_t total = 0;
	while (total < length) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		auto destination = static_cast<uint8_t *>(buffer) + total;
		idx_t bytes_read;
		if (cached_handle && can_skip_by_seek) {
			bytes_read = ReadRemoteWindow(destination, length - total, position + total);
		} else if (buffer_locally) {
			bytes_read = ReadLocalWindow(destination, length - total, position + total);
		} else {
			bytes_read = NumericCast<idx_t>(RawHandle().Read(destination, length - total));
		}
		if (bytes_read == 0) {
			if (total > 0) {
				// Ended mid-read. Fatal inside a file or section header,
				// tolerated once record iteration has begun.
				truncated_tail = true;
			}
			return false;
		}
		total += NumericCast<idx_t>(bytes_read);
	}
	position += length;
	PublishProgress();
	return true;
}

void CaptureReader::ReadExact(void *buffer, idx_t length, const char *description) {
	if (length > 0 && !ReadMaybe(buffer, length)) {
		EndOfRecord(description);
	}
}

// Asks the kernel to read ahead of a sparse local scan. Decided once per
// file: only a file on disk, and a file system that cannot say so is not
// treated as one.
void CaptureReader::Readahead(uint64_t next) {
	if (!readahead_checked) {
		readahead_checked = true;
		bool on_disk = false;
		try {
			on_disk = handle->OnDiskFile();
		} catch (const std::exception &) {
			// Readahead is only a hint: a file system that cannot say whether a
			// file is on disk is scanned without it, never failed for it.
			on_disk = false;
		}
		if (on_disk) {
			readahead = make_uniq<packetquapture::SparseReadahead>(handle->GetPath(), seekable_size);
		}
	}
	if (readahead) {
		readahead->Ahead(next);
	}
}

// A capture that stops inside a record was cut short mid-write, which is
// ordinary for real captures -- but only once the file has proven itself by
// yielding a complete record. Before that, a short read is indistinguishable
// from a misidentified or corrupt file, and a silently empty result would
// hide that, so it stays a hard error.
void CaptureReader::EndOfRecord(const char *description) {
	if (header_complete && complete_records > 0) {
		truncated_tail = true;
		throw TruncatedTailSignal {};
	}
	throw IOException("Unexpected end of '%s' while reading %s", file.path, description);
}

// On a file whose size is known, a record that claims more bytes than remain
// is truncated. Ends the scan the way a short read would.
void CaptureReader::RequireAvailable(idx_t length, const char *description) {
	if (can_skip_by_seek && (position > seekable_size || length > seekable_size - position)) {
		EndOfRecord(description);
	}
}

void CaptureReader::Skip(idx_t length, const char *description) {
	if (length == 0) {
		return;
	}
	if (can_skip_by_seek) {
		if (position > seekable_size || length > seekable_size - position) {
			EndOfRecord(description);
		}
		if (buffer_locally) {
			// A gap this small shares pages with the headers around it, so upcoming
			// records are worth windowing. A wider gap returns the scan to cursor
			// reads, which keeps sparse metadata traversals off the payload bytes.
			window_worthwhile = length <= LOCAL_SKIP_THRESHOLD;
			if (!window_worthwhile) {
				// Window refills are positioned and leave the cursor behind; restore
				// it before the next cursor read.
				handle->Seek(position + length);
				if (length <= LOCAL_READAHEAD_MAX_GAP) {
					Readahead(position + length);
				}
			}
		} else if (!cached_handle) {
			handle->Seek(position + length);
		}
		position += length;
		PublishProgress();
		return;
	}
	std::array<uint8_t, 8192> buffer {};
	while (length > 0) {
		const auto chunk_size = MinValue<idx_t>(length, buffer.size());
		ReadExact(buffer.data(), chunk_size, description);
		length -= chunk_size;
	}
}

} // namespace duckdb
