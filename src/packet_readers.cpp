#include "packet_readers.hpp"
#include "capture_bind.hpp"
#include "capture_vectors.hpp"
#include "inventory_reader.hpp"

#include "duckdb/common/multi_file/multi_file_reader.hpp"
#include "duckdb/execution/execution_context.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {
namespace {

using ColumnGroup = std::pair<ColumnStage, vector<std::pair<string, LogicalType>>>;

// read_packets' decoded columns, after read_pcap's.
static vector<ColumnGroup> DecodedColumnGroups() {
	// Grouped by the decode stage that produces them, so a column added to a group
	// takes that group's stage and no other column's stage moves.
	return {
	    {STAGE_LINK,
	     {{"src_mac", LogicalType::VARCHAR},
	      {"dst_mac", LogicalType::VARCHAR},
	      {"ether_type", LogicalType::USMALLINT},
	      {"vlan_ids", LogicalType::LIST(LogicalType::USMALLINT)}}},
	    {STAGE_NETWORK,
	     {{"ip_version", LogicalType::UTINYINT},
	      {"src_ip", LogicalType::VARCHAR},
	      {"dst_ip", LogicalType::VARCHAR},
	      {"ip_protocol", LogicalType::UTINYINT},
	      {"ip_ttl", LogicalType::UTINYINT},
	      {"ip_fragment_offset", LogicalType::UINTEGER},
	      {"ip_more_fragments", LogicalType::BOOLEAN},
	      {"ip_id", LogicalType::UINTEGER}}},
	    {STAGE_TRANSPORT,
	     {{"src_port", LogicalType::USMALLINT},
	      {"dst_port", LogicalType::USMALLINT},
	      {"tcp_flags", LogicalType::USMALLINT},
	      {"tcp_seq", LogicalType::UINTEGER},
	      {"tcp_ack", LogicalType::UINTEGER},
	      {"tcp_header_length", LogicalType::UTINYINT},
	      {"udp_length", LogicalType::USMALLINT},
	      {"payload_offset", LogicalType::UINTEGER},
	      {"payload_length", LogicalType::UINTEGER},
	      {"tcp_fin", LogicalType::BOOLEAN},
	      {"tcp_syn", LogicalType::BOOLEAN},
	      {"tcp_rst", LogicalType::BOOLEAN},
	      {"tcp_psh", LogicalType::BOOLEAN},
	      {"tcp_ack_flag", LogicalType::BOOLEAN},
	      {"tcp_urg", LogicalType::BOOLEAN},
	      {"tcp_ece", LogicalType::BOOLEAN},
	      {"tcp_cwr", LogicalType::BOOLEAN}}},
	};
}

static unique_ptr<FunctionData> PacketsBind(ClientContext &context, TableFunctionBindInput &input,
                                            vector<LogicalType> &return_types, vector<string> &names) {
	auto result = PcapBind(context, input, return_types, names);
	const auto decoded = DecodedColumnGroups();
	// Parsed from the TCP payload of each packet on its own, with no reassembly:
	// a field needing bytes from another segment is reported absent, and
	// tls_truncated says whether it was absent or merely out of reach.
	const vector<std::pair<string, LogicalType>> tls = {{"is_tls", LogicalType::BOOLEAN},
	                                                    {"tls_record_type", LogicalType::UTINYINT},
	                                                    {"tls_record_version", LogicalType::USMALLINT},
	                                                    {"tls_handshake_type", LogicalType::UTINYINT},
	                                                    {"tls_sni", LogicalType::VARCHAR},
	                                                    {"tls_truncated", LogicalType::BOOLEAN}};
	auto &bind = result->Cast<PcapBindData>();
	for (const auto &group : decoded) {
		for (const auto &column : group.second) {
			names.push_back(column.first);
			return_types.push_back(column.second);
		}
		bind.AppendStages(group.first, group.second.size());
	}
	if (return_types.size() != TLS_COLUMN_BEGIN || tls.size() != TLS_COLUMN_COUNT) {
		throw InternalException("read_packets column layout does not match the declared TLS boundaries");
	}
	// The cell writers find column groups by position.
	PQ_ASSERT(names[PACKET_COLUMN_COUNT] == "src_mac");
	PQ_ASSERT(names[NETWORK_COLUMNS_BEGIN] == "ip_version");
	PQ_ASSERT(names[TRANSPORT_COLUMNS_BEGIN] == "src_port");
	PQ_ASSERT(names[TCP_FLAG_COLUMNS_BEGIN] == "tcp_fin");
	for (const auto &column : tls) {
		names.push_back(column.first);
		return_types.push_back(column.second);
	}
	bind.AppendStages(STAGE_TLS, tls.size());
	bind.types = return_types;
	return result;
}

static unique_ptr<FunctionData> DnsBind(ClientContext &context, TableFunctionBindInput &input,
                                        vector<LogicalType> &return_types, vector<string> &names) {
	auto result = PacketsBind(context, input, return_types, names);
	AppendDnsColumns(return_types, names);
	auto &bind = result->Cast<PcapBindData>();
	bind.AppendStages(STAGE_DNS, DNS_COLUMN_COUNT);
	bind.types = return_types;
	bind.dns_scan = true;
	return result;
}

static bool SupportsPacketFilter(const FunctionData &data, idx_t column) {
	const auto &bind = data.Cast<PcapBindData>();
	return column < bind.base_column_count && bind.types[column].id() != LogicalTypeId::LIST;
}

// The decode depth and extra stages a scan needs, from the columns it reads,
// including filter-only columns.
static void PlanDecodeStages(const PcapBindData &bind, const vector<column_t> &column_ids,
                             CaptureScanOptions &options) {
	// Filter-only packet columns still determine the required decode depth.
	for (const auto column : column_ids) {
		if (column >= bind.base_column_count) {
			continue;
		}
		const auto stage = bind.StageOf(column);
		if (stage == STAGE_PACKET_DATA) {
			options.materialize_packet_data = true;
			continue;
		}
		if (stage == STAGE_DNS) {
			options.decode_dns = true;
		}
		if (stage == STAGE_TLS) {
			options.decode_tls = true;
		}
		if (stage == STAGE_PACKET) {
			continue;
		}
		// Stages past the decode ladder still need the transport payload located.
		const auto depth = static_cast<packetquapture::DecodeDepth>(MinValue<unsigned>(STAGE_TRANSPORT, stage));
		if (depth > options.decode_depth) {
			options.decode_depth = depth;
		}
	}
}

// Pushes the packet-column filters a scan can evaluate itself, so packets that
// fail them are skipped as early in decoding as possible.
static void PushPacketFilters(const PcapBindData &bind, TableFunctionInitInput &input, PcapGlobalState &global) {
	auto &options = global.options;
	if (input.filters) {
		for (const auto &entry : input.filters->filters) {
			const auto &filter = *entry.second;
			// These are advisory filters; the remaining join/filter still enforces SQL semantics.
			if (filter.filter_type == TableFilterType::OPTIONAL_FILTER ||
			    filter.filter_type == TableFilterType::DYNAMIC_FILTER ||
			    filter.filter_type == TableFilterType::BLOOM_FILTER) {
				continue;
			}
			const auto column = input.column_ids[entry.first];
			// Join filters can arrive after physical planning (including conjunctions
			// of advisory filters). Never interpret partition/list columns as packet fields.
			// Their static predicates remain above the scan; joins enforce dynamic ones.
			if (!SupportsPacketFilter(bind, column)) {
				continue;
			}
			global.filters.push_back({column, filter.Copy()});
			options.filter_stages[bind.StageOf(column)] = true;
		}
	}
}

static unique_ptr<GlobalTableFunctionState> PcapInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<PcapBindData>();
	map<string, idx_t> reasons;
	auto result = make_uniq<PcapGlobalState>(SelectCatalogFiles(context, bind, input, reasons));
	result->catalog_reasons = std::move(reasons);
	vector<OpenFileInfo> selected_files;
	for (auto index : result->selected_indices) {
		selected_files.push_back(bind.files[index]);
	}
	result->progress.Initialize(context, selected_files, false, bind.compression);
	// DuckDB can keep filter-only columns out of the scan output. Unsupported
	// partition/list filters are restored above the scan with their own projection.
	if (input.projection_ids.empty()) {
		result->column_ids = input.column_ids;
	} else {
		for (auto index : input.projection_ids) {
			result->column_ids.push_back(input.column_ids[index]);
		}
	}
	auto &options = result->options;
	options.compression = bind.compression;
	// Every base column of a decoding scan must carry a stage. Without this a bind
	// that appends columns and forgets their stages would silently under-decode them.
	if (bind.column_stages.size() != bind.base_column_count) {
		throw InternalException("capture scan has %llu columns but %llu column stages",
		                        static_cast<uint64_t>(bind.base_column_count),
		                        static_cast<uint64_t>(bind.column_stages.size()));
	}
	options.dns_scan = bind.dns_scan;
	if (bind.dns_scan) {
		options.decode_depth = packetquapture::DecodeDepth::TRANSPORT;
	}
	PlanDecodeStages(bind, input.column_ids, options);
	PushPacketFilters(bind, input, *result);
	return std::move(result);
}

static unique_ptr<LocalTableFunctionState> PcapInitLocal(ExecutionContext &context, TableFunctionInitInput &input,
                                                         GlobalTableFunctionState *global_state) {
	auto &global = global_state->Cast<PcapGlobalState>();
	auto &bind = input.bind_data->Cast<PcapBindData>();
	auto result = make_uniq<PcapLocalState>();
	result->options = global.options;
	for (const auto &definition : global.filters) {
		result->filters.push_back(make_uniq<PacketFilter>(context.client, definition.column,
		                                                  bind.StageOf(definition.column),
		                                                  bind.types[definition.column], *definition.filter));
	}
	result->options.filters = &result->filters;
	return std::move(result);
}


static void PcapScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &bind_data = input.bind_data->Cast<PcapBindData>();
	auto &global = input.global_state->Cast<PcapGlobalState>();
	auto &state = input.local_state->Cast<PcapLocalState>();
	PQ_ASSERT(global.column_ids.size() == output.ColumnCount());
	idx_t output_count = 0;
	while (output_count < STANDARD_VECTOR_SIZE) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		if (!state.reader) {
			idx_t file_index;
			if (!global.scheduler.Claim(file_index)) {
				break;
			}
			state.file_index = global.selected_indices[file_index];
			state.reader = make_uniq<CaptureReader>(context, bind_data.files[state.file_index], state.options,
			                                        &global.progress, file_index);
		}
		auto &record = state.record;
		if (!state.reader->Next(record)) {
			state.reader.reset();
			continue;
		}
		if (!record.selected) {
			continue;
		}
		for (idx_t output_column = 0; output_column < global.column_ids.size(); output_column++) {
			if (!bind_data.SetPartition(output.data[output_column], output_count, global.column_ids[output_column],
			                            state.file_index)) {
				SetRecordValue(output.data[output_column], output_count, global.column_ids[output_column], record);
			}
		}
		output_count++;
	}
	output.SetCardinality(output_count);
}

static TableFunction ReadPcapFunction() {
	TableFunction function("read_pcap", {LogicalType::VARCHAR}, PcapScan, BindCapture<PcapBind>, PcapInit,
	                       PcapInitLocal);
	function.projection_pushdown = true;
	function.table_scan_progress = CaptureScanProgress;
	function.filter_pushdown = true;
	function.filter_prune = true;
	function.supports_pushdown_type = SupportsPacketFilter;
	function.pushdown_complex_filter = NormalizePacketFilters;
	AddCaptureOptions(function);
	AddCatalogOptions(function);
	return function;
}


// The per-packet readers: read_pcap, read_packets and read_dns.

} // namespace

void RegisterPacketReaders(ExtensionLoader &loader) {
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(ReadPcapFunction()));
	TableFunction packets("read_packets", {LogicalType::VARCHAR}, PcapScan, BindCapture<PacketsBind>, PcapInit,
	                      PcapInitLocal);
	packets.projection_pushdown = true;
	packets.table_scan_progress = CaptureScanProgress;
	packets.filter_pushdown = true;
	packets.filter_prune = true;
	packets.supports_pushdown_type = SupportsPacketFilter;
	packets.pushdown_complex_filter = NormalizePacketFilters;
	AddCaptureOptions(packets);
	AddCatalogOptions(packets);
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(packets));
	TableFunction dns("read_dns", {LogicalType::VARCHAR}, PcapScan, BindCapture<DnsBind>, PcapInit, PcapInitLocal);
	dns.projection_pushdown = true;
	dns.table_scan_progress = CaptureScanProgress;
	dns.filter_pushdown = true;
	dns.filter_prune = true;
	dns.supports_pushdown_type = SupportsPacketFilter;
	dns.pushdown_complex_filter = NormalizePacketFilters;
	AddCaptureOptions(dns);
	AddCatalogOptions(dns);
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(dns));
}

} // namespace duckdb
