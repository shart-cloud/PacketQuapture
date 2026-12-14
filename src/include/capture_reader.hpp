#pragma once

#include "capture_inventory.hpp"
#include "capture_progress.hpp"
#include "dns_decoder.hpp"
#include "packet_decoder.hpp"
#include "pq_assert.hpp"
#include "sparse_readahead.hpp"
#include "tls_record.hpp"

#include "duckdb/common/enums/file_compression_type.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/open_file_info.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/types/selection_vector.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/execution/expression_executor.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/planner/expression.hpp"
#include "duckdb/planner/table_filter.hpp"
#include "duckdb/storage/buffer/buffer_handle.hpp"
#include "duckdb/storage/caching_file_system.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <set>

namespace duckdb {

enum class ByteOrder : uint8_t { LITTLE, BIG };
enum class CaptureFormat : uint8_t { PCAP, PCAPNG };

struct PacketRecord {
	string filename;
	uint64_t packet_number = 0;
	bool has_timestamp = false;
	timestamp_t timestamp;
	uint32_t captured_length = 0;
	uint32_t original_length = 0;
	uint32_t link_type = 0;
	uint32_t interface_id = 0;
	uint64_t packet_offset = 0;
	CaptureFormat format = CaptureFormat::PCAP;
	vector<uint8_t> packet_data;
	vector<uint8_t> transport_data;
	uint32_t section_number = 0;
	packetquapture::DecodedPacket decoded;
	packetquapture::DnsMessage dns;
	packetquapture::TlsRecord tls;
	bool selected = true;
};

struct PcapNgInterface {
	uint32_t link_type = 0;
	uint32_t snap_length = 0;
	long double ticks_per_second = 1000000.0L;
};

// A column's stage names the work a scan must finish before the column can be
// produced. Stages 1-3 mirror DecodeDepth and are cast to it; the others name
// work that sits outside the decode ladder. Each bind records the stage of every
// column it appends, so adding columns never shifts the meaning of existing ones.
enum ColumnStage : uint8_t {
	STAGE_PACKET = 0,
	STAGE_LINK = 1,
	STAGE_NETWORK = 2,
	STAGE_TRANSPORT = 3,
	STAGE_DNS = 4,
	STAGE_TLS = 5,
	STAGE_PACKET_DATA = 6,
	STAGE_COUNT = 7,
};

static_assert(static_cast<unsigned>(packetquapture::DecodeDepth::LINK) == STAGE_LINK &&
                  static_cast<unsigned>(packetquapture::DecodeDepth::NETWORK) == STAGE_NETWORK &&
                  static_cast<unsigned>(packetquapture::DecodeDepth::TRANSPORT) == STAGE_TRANSPORT,
              "stages 1-3 are cast to DecodeDepth");

// read_packets appends the TLS columns after the decoded packet columns, and
// read_dns appends its own after those. Value dispatch is index-based, so the
// boundaries live here rather than as literals at each site.
constexpr column_t PACKET_COLUMN_COUNT = 11;
constexpr column_t PCAP_TIMESTAMP_COLUMN = 2;
// Stream and flow scans end an output batch once its estimated size passes a
// limit, so one batch of large rows cannot exhaust memory. The estimates are
// deliberately conservative, not measured: a fixed share per row for its scalar
// columns and vector overhead, plus each variable-size field.
constexpr idx_t ROW_BASE_BYTES = 1024;
// One list element: its list entry, validity bit and value.
constexpr idx_t LIST_ENTRY_BYTES = 32;
// Payload bytes are charged several times over: the row's own copy, the copies
// a batch keeps while it is built, and string headers.
constexpr idx_t PAYLOAD_COPIES = 4;
// A decoded DNS resource record: its name, text form, raw data and struct.
constexpr idx_t DNS_RECORD_BYTES = 4096;
// A certificate struct's fixed fields, before its text.
constexpr idx_t CERTIFICATE_BASE_BYTES = 512;
// read_packets column groups, in schema order; PacketsBind checks them against the names.
constexpr column_t NETWORK_COLUMNS_BEGIN = 15;
constexpr column_t TRANSPORT_COLUMNS_BEGIN = 23;
constexpr column_t TCP_FLAG_COLUMNS_BEGIN = 32;
constexpr column_t TLS_COLUMN_BEGIN = 40;
constexpr column_t TLS_COLUMN_COUNT = 6;
constexpr column_t DNS_COLUMN_BEGIN = TLS_COLUMN_BEGIN + TLS_COLUMN_COUNT;
constexpr column_t DNS_COLUMN_COUNT = 14;
// read_dns_messages keeps the same dns_* columns but puts them after its own
// per-message columns, so it remaps into the block above.
constexpr column_t MESSAGE_DNS_COLUMN_BEGIN = 20;
constexpr column_t MESSAGE_DNS_COLUMN_END = MESSAGE_DNS_COLUMN_BEGIN + DNS_COLUMN_COUNT;

class PacketFilter {
public:
	PacketFilter(ClientContext &context, column_t column_p, unsigned stage_p, const LogicalType &type,
	             const TableFilter &filter);
	bool Matches(const PacketRecord &record);
	column_t column;
	unsigned stage;

private:
	unique_ptr<Expression> expression;
	unique_ptr<ExpressionExecutor> executor;
	DataChunk input;
	SelectionVector selected {1}; // one row per call, allocated once
};

struct CaptureScanOptions {
	bool materialize_packet_data = false;
	bool flow_scan = false;
	bool inventory_scan = false;
	bool dns_scan = false, decode_dns = false;
	bool decode_tls = false;
	bool reassemble_dns = false, reassemble_tcp = false;
	FileCompressionType compression = FileCompressionType::AUTO_DETECT;
	packetquapture::DecodeDepth decode_depth = packetquapture::DecodeDepth::NONE;
	std::array<bool, STAGE_COUNT> filter_stages {};
	// The pushed-down filters of the scanning thread, set where filter_stages has
	// any stage; owned by that thread's local state.
	vector<unique_ptr<PacketFilter>> *filters = nullptr;
};

bool FiltersMatch(vector<unique_ptr<PacketFilter>> *filters, const PacketRecord &record, unsigned stage);

struct CaptureGlobalState : public GlobalTableFunctionState {
	CaptureProgress progress;
};

double CaptureScanProgress(ClientContext &, const FunctionData *, const GlobalTableFunctionState *state);

// Every input occurrence is work, including duplicate paths. Bind data owns the
// immutable file list for the lifetime of the global and local scan states.
class FileScheduler {
public:
	explicit FileScheduler(idx_t file_count_p) : file_count(file_count_p) {
	}

	bool Claim(idx_t &index) {
		index = next_file.fetch_add(1, std::memory_order_relaxed);
		return index < file_count;
	}

	idx_t MaxThreads() const {
		// DuckDB still creates one local state for an empty scan.
		return MaxValue<idx_t>(1, file_count);
	}

private:
	const idx_t file_count;
	std::atomic<idx_t> next_file {0};
};

class CaptureReader {
public:
	CaptureReader(ClientContext &context, const OpenFileInfo &file_p, const CaptureScanOptions &options_p,
	              CaptureProgress *progress_p = nullptr, idx_t file_index = 0);

	bool Next(PacketRecord &record);

	const CaptureIdentity &InventoryBefore() const {
		return inventory_before;
	}
	CaptureIdentity InventoryAfter();
	const std::set<uint32_t> &InventoryLinks() const {
		return inventory_links;
	}
	string InventoryFormat() const {
		return format == CaptureFormat::PCAP ? "pcap" : "pcapng";
	}
	// True when the capture ended partway through a record.
	bool SawTruncatedTail() const {
		return truncated_tail;
	}
	uint32_t SectionNumber() const {
		return format == CaptureFormat::PCAP ? 1 : section_number;
	}

private:
	class PacketPrefix;

	void PublishProgress(bool force = false);
	FileHandle &RawHandle();
	FileHandle &IdentityHandle();
	idx_t ReadRemoteWindow(void *buffer, idx_t length, uint64_t offset);
	idx_t ReadLocalWindow(void *buffer, idx_t length, uint64_t offset);
	void Initialize();
	void InitializePcap(ByteOrder order_p, bool nanosecond_timestamps_p);
	void ReadInitialSectionHeader();
	void ReadSectionHeaderAfterHeader(const std::array<uint8_t, 8> &header);
	void SetPcapNgByteOrder(const uint8_t *magic);
	void FinishSectionHeader(uint32_t block_length);
	bool NextPcap(PacketRecord &record);
	bool NextPcapNg(PacketRecord &record);
	void ReadInterfaceDescription(uint32_t block_length);
	void ReadEnhancedPacket(uint32_t block_length, PacketRecord &record);
	void ReadSimplePacket(uint32_t block_length, PacketRecord &record);
	static void ResetRecord(PacketRecord &record);
	bool Accept(PacketRecord &record, unsigned stage) const;
	static void DecodeDnsPayload(PacketRecord &record, const uint8_t *bytes);
	void ReadPacketData(PacketRecord &record, idx_t length);
	timestamp_t TimestampFromParts(uint64_t seconds, uint64_t fraction, long double ticks_per_second) const;
	timestamp_t TimestampFromTicks(uint64_t ticks, long double ticks_per_second) const;
	timestamp_t CheckedTimestamp(long double micros) const;
	void ValidatePacketLength(uint32_t length) const;
	void ValidateBlockLength(uint32_t length, uint32_t minimum, const char *description) const;
	void ValidateTrailer(const uint8_t *trailer, uint32_t expected_length) const;
	void ReadAndValidateTrailer(uint32_t expected_length);
	bool ReadMaybe(void *buffer, idx_t length);
	void ReadExact(void *buffer, idx_t length, const char *description);
	void Readahead(uint64_t next);
	[[noreturn]] void EndOfRecord(const char *description);
	void RequireAvailable(idx_t length, const char *description);
	void Skip(idx_t length, const char *description);

	// Reader state.
	CaptureIdentity inventory_before;
	std::set<uint32_t> inventory_links;
	OpenFileInfo file;
	ClientContext &context;
	FileSystem &fs;
	unique_ptr<FileHandle> handle;
	unique_ptr<CachingFileSystem> caching_fs;
	unique_ptr<CachingFileHandle> cached_handle;
	BufferHandle window;
	data_ptr_t window_data = nullptr;
	idx_t window_start = 0, window_length = 0;
	unsafe_unique_array<data_t> local_window;
	idx_t local_start = 0, local_length = 0;
	bool buffer_locally = false;
	unique_ptr<packetquapture::SparseReadahead> readahead;
	bool readahead_checked = false;
	bool window_worthwhile = false;
	const CaptureScanOptions &options;
	CaptureProgress *progress;
	uint64_t published_position = 0;
	bool can_skip_by_seek = false;
	// Set once the file/section header is parsed; gates tail tolerance.
	bool header_complete = false;
	bool truncated_tail = false;
	// Records returned in full; gates tail tolerance alongside header_complete.
	uint64_t complete_records = 0;
	uint64_t seekable_size = 0;
	// The bytes of the current packet read so far, reused across packets.
	vector<uint8_t> packet_prefix;
	CaptureFormat format = CaptureFormat::PCAP;
	ByteOrder order = ByteOrder::LITTLE;
	bool nanosecond_timestamps = false;
	uint32_t pcap_link_type = 0;
	uint64_t position = 0;
	uint64_t packet_number = 0;
	uint32_t section_number = 0;
	vector<PcapNgInterface> interfaces;
};

} // namespace duckdb
