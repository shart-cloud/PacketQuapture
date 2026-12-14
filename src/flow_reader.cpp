#include "flow_reader.hpp"
#include "capture_bind.hpp"
#include "capture_vectors.hpp"
#include "flow_aggregator.hpp"
#include "scan_budget.hpp"

#include "duckdb/common/multi_file/multi_file_reader.hpp"
#include "duckdb/common/types/interval.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <atomic>

namespace duckdb {
namespace {

struct FlowGlobalState : public CaptureGlobalState {
	FlowGlobalState(ClientContext &context, const PcapBindData &bind)
	    : scheduler(bind.selected_indices.size()), file_count(bind.selected_indices.size()) {
		budget = context.registered_state->GetOrCreate<FlowQueryBudget>("packetquapture_flow_budget", context);
		if (bind.flow_plan) {
			bind.flow_plan->sealed.store(true);
			PQ_ASSERT(bind.flow_plan->scans.load() > 0); // bind registered this scan
			max_workers = MaxValue<idx_t>(1, budget->Slots() / bind.flow_plan->scans.load());
		}
		max_workers = MinValue<idx_t>(max_workers, MaxValue<idx_t>(1, file_count));
		if (file_count) {
			initial = make_uniq<FlowReservation>(budget);
			if (!initial->Acquired()) {
				throw OutOfMemoryException("PacketQuapture cannot reserve %llu MiB for a flow worker. "
				                           "Increase packetquapture_flow_memory_mb or memory_limit; "
				                           "all flow scans in this query share the budget.",
				                           FLOW_WORKER_BYTES / (1024 * 1024));
			}
		}
	}
	idx_t MaxThreads() const override {
		return max_workers;
	}
	unique_ptr<FlowReservation> Admit() {
		lock_guard<mutex> guard(lock);
		if (admitted >= max_workers) {
			return nullptr;
		}
		++admitted;
		PQ_ASSERT(admitted <= max_workers);
		if (initial) {
			return std::move(initial);
		}
		auto result = make_uniq<FlowReservation>(budget);
		if (!result->Acquired()) {
			// The slot goes back, so a later worker can still try the budget.
			--admitted;
			return nullptr;
		}
		return result;
	}
	void Drained() {
		if (drained.fetch_add(1, std::memory_order_relaxed) + 1 == file_count) {
			progress.Finish();
		}
	}
	FileScheduler scheduler;
	const idx_t file_count;
	shared_ptr<FlowQueryBudget> budget;
	unique_ptr<FlowReservation> initial;
	mutex lock;
	std::atomic<idx_t> drained {0};
	idx_t max_workers = 1, admitted = 0;
	vector<column_t> columns;
	CaptureScanOptions options;
};

struct FlowScanState : public LocalTableFunctionState {
	unique_ptr<FlowReservation> reservation;
	idx_t file_index = 0;
	bool initialized = false, finished = false;
	unique_ptr<CaptureReader> reader;
	unique_ptr<packetquapture::FlowAggregator> aggregator;
	PacketRecord record; // reused for every packet
};
static unique_ptr<LocalTableFunctionState> FlowsInitLocal(ExecutionContext &, TableFunctionInitInput &,
                                                          GlobalTableFunctionState *) {
	return make_uniq<FlowScanState>();
}
// read_flows column groups, in schema order; FlowsBind checks them against the names.
static const column_t FLOW_COUNTER_COLUMNS_BEGIN = 15;
static const column_t FLOW_STATE_COLUMNS_BEGIN = 28;

// read_flows's schema, one column per line so each name sits beside its type.
static void FlowsSchema(vector<LogicalType> &types, vector<string> &names) {
	types.clear();
	names.clear();
	auto column = [&](const char *name, const LogicalType &type) {
		names.emplace_back(name);
		types.push_back(type);
	};
	column("filename", LogicalType::VARCHAR);
	column("input_index", LogicalType::UBIGINT);
	column("flow_id", LogicalType::UBIGINT);
	column("section_number", LogicalType::UINTEGER);
	column("interface_id", LogicalType::UINTEGER);
	column("vlan_ids", LogicalType::LIST(LogicalType::USMALLINT));
	column("first_packet_number", LogicalType::UBIGINT);
	column("last_packet_number", LogicalType::UBIGINT);
	column("transport", LogicalType::VARCHAR);
	column("ip_version", LogicalType::UTINYINT);
	column("orig_ip", LogicalType::VARCHAR);
	column("orig_port", LogicalType::USMALLINT);
	column("resp_ip", LogicalType::VARCHAR);
	column("resp_port", LogicalType::USMALLINT);
	column("originator_basis", LogicalType::VARCHAR);
	column("orig_packets", LogicalType::UBIGINT);
	column("resp_packets", LogicalType::UBIGINT);
	column("orig_captured_bytes", LogicalType::UBIGINT);
	column("resp_captured_bytes", LogicalType::UBIGINT);
	column("orig_reported_bytes", LogicalType::UBIGINT);
	column("resp_reported_bytes", LogicalType::UBIGINT);
	column("orig_payload_bytes", LogicalType::UBIGINT);
	column("resp_payload_bytes", LogicalType::UBIGINT);
	column("first_timestamp", LogicalType::TIMESTAMP);
	column("last_timestamp", LogicalType::TIMESTAMP);
	column("duration", LogicalType::INTERVAL);
	column("missing_timestamp_packets", LogicalType::UBIGINT);
	column("late_packets", LogicalType::UBIGINT);
	column("orig_tcp_flags", LogicalType::USMALLINT);
	column("resp_tcp_flags", LogicalType::USMALLINT);
	column("handshake_complete", LogicalType::BOOLEAN);
	column("syn_seen", LogicalType::BOOLEAN);
	column("fin_seen", LogicalType::BOOLEAN);
	column("reset_seen", LogicalType::BOOLEAN);
	column("simultaneous_open", LogicalType::BOOLEAN);
	column("equal_endpoints", LogicalType::BOOLEAN);
	column("partial_session", LogicalType::BOOLEAN);
	column("ambiguous", LogicalType::BOOLEAN);
	column("finalized_by", LogicalType::VARCHAR);
}

static unique_ptr<FunctionData> FlowsBind(ClientContext &context, TableFunctionBindInput &input,
                                          vector<LogicalType> &types, vector<string> &names) {
	auto result = PcapBind(context, input, types, names);
	auto &bind = result->Cast<PcapBindData>();
	bind.flow_scan = true;
	for (auto &entry : input.named_parameters) {
		if (StringUtil::CIEquals(entry.first, "max_active_flows")) {
			if (entry.second.IsNull()) {
				throw BinderException("max_active_flows must not be NULL");
			}
			auto value = entry.second.GetValue<uint64_t>();
			if (!value || value > 16384) {
				throw BinderException("max_active_flows must be between 1 and 16384");
			}
			bind.flow_limits.max_flows = value;
		} else if (StringUtil::CIEquals(entry.first, "tcp_idle_timeout") ||
		           StringUtil::CIEquals(entry.first, "udp_idle_timeout")) {
			const auto micros = IdleTimeoutMicros(entry.second, "Flow");
			if (StringUtil::CIEquals(entry.first, "tcp_idle_timeout")) {
				bind.flow_limits.tcp_idle_us = micros;
			} else {
				bind.flow_limits.udp_idle_us = micros;
			}
		}
	}
	FlowsSchema(types, names);
	// The cell writers find column groups by position.
	PQ_ASSERT(names.size() == 39);
	PQ_ASSERT(names[FLOW_COUNTER_COLUMNS_BEGIN] == "orig_packets");
	PQ_ASSERT(names[FLOW_STATE_COLUMNS_BEGIN] == "orig_tcp_flags");
	bind.types = types;
	bind.flow_plan = context.registered_state->GetOrCreate<FlowPlanRegistry>("packetquapture_flow_plans")->Register();
	return result;
}
static unique_ptr<GlobalTableFunctionState> FlowsInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<PcapBindData>();
	auto state = make_uniq<FlowGlobalState>(context, bind);
	state->progress.Initialize(context, bind.SelectedFiles(), true, bind.compression);
	state->columns = input.column_ids;
	state->options.compression = bind.compression;
	state->options.flow_scan = true;
	state->options.decode_depth = packetquapture::DecodeDepth::TRANSPORT;
	return std::move(state);
}
// The session's identity: file, ids, endpoints and how its originator was chosen.
static void SetFlowKeyValue(Vector &v, idx_t row, column_t col, const PcapBindData &bind, idx_t file,
                            const packetquapture::FlowSummary &flow) {
	PQ_ASSERT(col < FLOW_COUNTER_COLUMNS_BEGIN);
	const auto &orig = flow.orig_is_low ? flow.key.low : flow.key.high;
	const auto &resp = flow.orig_is_low ? flow.key.high : flow.key.low;
	const bool tcp = flow.key.protocol == 6;
	switch (col) {
	case 0:
		SetStringCell(v, row, bind.files[file].path);
		break;
	case 1:
		SetDecodedScalar<uint64_t>(v, row, file + 1);
		break;
	case 2:
		SetDecodedScalar<uint64_t>(v, row, FlowScanId(flow.first_packet, file, bind.files.size()));
		break;
	case 3:
		SetDecodedScalar<uint32_t>(v, row, flow.section);
		break;
	case 4:
		SetDecodedScalar<uint32_t>(v, row, flow.key.interface_id);
		break;
	case 5:
		PQ_ASSERT(flow.key.vlan_count <= flow.key.vlans.size());
		SetScalarListCell(v, row, flow.key.vlans.data(), flow.key.vlan_count);
		break;
	case 6:
		SetDecodedScalar<uint64_t>(v, row, flow.first_packet);
		break;
	case 7:
		SetDecodedScalar<uint64_t>(v, row, flow.last_packet);
		break;
	case 8:
		if (tcp) {
			SetStringCell(v, row, "tcp", 3);
		} else {
			SetStringCell(v, row, "udp", 3);
		}
		break;
	case 9:
		SetDecodedScalar<uint8_t>(v, row, flow.key.ip_version);
		break;
	case 10:
		SetIpCell(v, row, orig.ip, flow.key.ip_version);
		break;
	case 11:
		SetDecodedScalar<uint16_t>(v, row, orig.port);
		break;
	case 12:
		SetIpCell(v, row, resp.ip, flow.key.ip_version);
		break;
	case 13:
		SetDecodedScalar<uint16_t>(v, row, resp.port);
		break;
	case 14:
		SetStringCell(v, row, flow.originator_basis);
		break;
	default:
		throw InternalException("Unexpected read_flows key column id %d", col);
	}
}

// Per-direction counters and the session's timing.
static void SetFlowCounterValue(Vector &v, idx_t row, column_t col, const packetquapture::FlowSummary &flow) {
	PQ_ASSERT(col >= FLOW_COUNTER_COLUMNS_BEGIN && col < FLOW_STATE_COLUMNS_BEGIN);
	switch (col) {
	case 15:
		SetDecodedScalar<uint64_t>(v, row, flow.orig.packets);
		break;
	case 16:
		SetDecodedScalar<uint64_t>(v, row, flow.resp.packets);
		break;
	case 17:
		SetDecodedScalar<uint64_t>(v, row, flow.orig.captured_bytes);
		break;
	case 18:
		SetDecodedScalar<uint64_t>(v, row, flow.resp.captured_bytes);
		break;
	case 19:
		SetDecodedScalar<uint64_t>(v, row, flow.orig.reported_bytes);
		break;
	case 20:
		SetDecodedScalar<uint64_t>(v, row, flow.resp.reported_bytes);
		break;
	case 21:
		SetDecodedScalar<uint64_t>(v, row, flow.orig.payload_bytes);
		break;
	case 22:
		SetDecodedScalar<uint64_t>(v, row, flow.resp.payload_bytes);
		break;
	case 23:
		SetDecodedScalar<timestamp_t>(v, row, timestamp_t(flow.first_timestamp));
		break;
	case 24:
		SetDecodedScalar<timestamp_t>(v, row, timestamp_t(flow.last_timestamp));
		break;
	case 25: {
		// The aggregator keeps first and last as the minimum and maximum seen, so
		// the duration is never negative and only the overflow needs a check.
		PQ_ASSERT(flow.last_timestamp >= flow.first_timestamp);
		if (flow.first_timestamp < 0 &&
		    flow.last_timestamp > NumericLimits<int64_t>::Maximum() + flow.first_timestamp) {
			throw OutOfRangeException("Flow duration exceeds INTERVAL microsecond capacity");
		}
		interval_t duration {0, 0, flow.last_timestamp - flow.first_timestamp};
		SetDecodedScalar<interval_t>(v, row, duration);
		break;
	}
	case 26:
		SetDecodedScalar<uint64_t>(v, row, flow.missing_timestamps);
		break;
	case 27:
		SetDecodedScalar<uint64_t>(v, row, flow.late_packets);
		break;
	default:
		throw InternalException("Unexpected read_flows counter column id %d", col);
	}
}

// TCP flags and the session-state flags derived from them.
static void SetFlowStateValue(Vector &v, idx_t row, column_t col, const packetquapture::FlowSummary &flow) {
	PQ_ASSERT(col >= FLOW_STATE_COLUMNS_BEGIN);
	const bool tcp = flow.key.protocol == 6;
	switch (col) {
	case 28:
		SetDecodedScalar<uint16_t>(v, row, flow.orig.flags);
		break;
	case 29:
		SetDecodedScalar<uint16_t>(v, row, flow.resp.flags);
		break;
	case 30:
		SetDecodedScalar<bool>(v, row, flow.handshake_complete);
		break;
	case 31:
		SetDecodedScalar<bool>(v, row, flow.syn_seen);
		break;
	case 32:
		SetDecodedScalar<bool>(v, row, flow.fin_seen);
		break;
	case 33:
		SetDecodedScalar<bool>(v, row, flow.reset_seen);
		break;
	case 34:
		SetDecodedScalar<bool>(v, row, flow.simultaneous_open);
		break;
	case 35:
		SetDecodedScalar<bool>(v, row, flow.equal_endpoints);
		break;
	case 36:
		SetDecodedScalar<bool>(v, row,
		                       !tcp || !flow.handshake_complete ||
		                           (!flow.reset_seen && !((flow.orig.flags & packetquapture::TCP_FIN) &&
		                                                  (flow.resp.flags & packetquapture::TCP_FIN))));
		break;
	case 37:
		SetDecodedScalar<bool>(v, row,
		                       flow.equal_endpoints || flow.simultaneous_open || flow.late_packets ||
		                           flow.missing_timestamps || flow.originator_basis == "first_packet");
		break;
	case 38:
		SetStringCell(v, row, flow.finalized_by);
		break;
	default:
		throw InternalException("Unexpected read_flows column id %d", col);
	}
}

static void SetFlowValue(Vector &v, idx_t row, column_t col, const PcapBindData &bind, idx_t file,
                         const packetquapture::FlowSummary &flow) {
	const bool tcp = flow.key.protocol == 6;
	if ((!tcp && col >= 28 && col <= 34) || ((col == 23 || col == 24) && !flow.has_timestamp) ||
	    (col == 25 && (!flow.has_timestamp || flow.missing_timestamps))) {
		FlatVector::SetNull(v, row, true);
		return;
	}
	if (col < FLOW_COUNTER_COLUMNS_BEGIN) {
		SetFlowKeyValue(v, row, col, bind, file, flow);
	} else if (col < FLOW_STATE_COLUMNS_BEGIN) {
		SetFlowCounterValue(v, row, col, flow);
	} else {
		SetFlowStateValue(v, row, col, flow);
	}
}
// What the aggregator needs of a packet; its decoded headers are moved out.
static packetquapture::PacketStamp Stamp(const PacketRecord &record) {
	packetquapture::PacketStamp stamp;
	stamp.number = record.packet_number;
	stamp.has_timestamp = record.has_timestamp;
	stamp.timestamp = record.timestamp.value;
	return stamp;
}

static packetquapture::FlowInput FlowInputOf(PacketRecord &record) {
	packetquapture::FlowInput packet;
	packet.section = record.section_number;
	packet.interface_id = record.interface_id;
	packet.captured_length = record.captured_length;
	packet.original_length = record.original_length;
	packet.stamp = Stamp(record);
	packet.packet = std::move(record.decoded);
	return packet;
}

static void FlowsScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &bind = input.bind_data->Cast<PcapBindData>();
	auto &global = input.global_state->Cast<FlowGlobalState>();
	auto &state = input.local_state->Cast<FlowScanState>();
	if (!state.initialized) {
		state.initialized = true;
		state.reservation = global.file_count ? global.Admit() : nullptr;
	}
	if (!state.reservation) {
		return;
	}
	idx_t count = 0, bytes = 0;
	while (count < STANDARD_VECTOR_SIZE && bytes < FLOW_OUTPUT_BATCH_BYTES) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		if (!state.reader) {
			idx_t work;
			if (!global.scheduler.Claim(work)) {
				break;
			}
			state.file_index = bind.selected_indices[work];
			state.aggregator = make_uniq<packetquapture::FlowAggregator>(bind.flow_limits);
			state.reader =
			    make_uniq<CaptureReader>(context, bind.files[state.file_index], global.options, &global.progress, work);
			state.finished = false;
		}
		packetquapture::FlowSummary flow;
		bool have_flow = false;
		try {
			have_flow = state.aggregator->Next(flow);
		} catch (const packetquapture::AssertionFailure &) {
			throw;
		} catch (const std::exception &exception) {
			ErrorData error(exception);
			error.Throw(StringUtil::Format("Flow scan '%s': ", bind.files[state.file_index].path));
		}
		if (have_flow) {
			for (idx_t i = 0; i < global.columns.size(); ++i) {
				if (!bind.SetPartition(output.data[i], count, global.columns[i], state.file_index)) {
					SetFlowValue(output.data[i], count, global.columns[i], bind, state.file_index, flow);
				}
			}
			bytes += ROW_BASE_BYTES + bind.files[state.file_index].path.size();
			++count;
			continue;
		}
		if (state.finished) {
			state.aggregator.reset();
			state.reader.reset();
			global.Drained();
			continue;
		}
		auto &record = state.record;
		if (!state.reader->Next(record)) {
			state.aggregator->Finish(state.reader->SectionNumber());
			state.finished = true;
			continue;
		}
		state.aggregator->Push(FlowInputOf(record));
	}
	output.SetCardinality(count);
	if (!count) {
		state.aggregator.reset();
		state.reader.reset();
		state.record = PacketRecord();
		state.reservation.reset();
	}
}

// Inventory catalogs are read as native DuckDB tables in the current transaction.

} // namespace

void RegisterFlowReader(ExtensionLoader &loader) {
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("packetquapture_flow_memory_mb",
	                        "Query-wide flow-worker budget in MiB, capped at half memory_limit", LogicalType::UBIGINT,
	                        Value::UBIGINT(192));
	TableFunction flows("read_flows", {LogicalType::VARCHAR}, FlowsScan, BindCapture<FlowsBind>, FlowsInit,
	                    FlowsInitLocal);
	flows.projection_pushdown = true;
	flows.table_scan_progress = CaptureScanProgress;
	flows.pushdown_complex_filter = PruneCaptureFiles;
	AddCaptureOptions(flows);
	flows.named_parameters["tcp_idle_timeout"] = LogicalType::INTERVAL;
	flows.named_parameters["udp_idle_timeout"] = LogicalType::INTERVAL;
	flows.named_parameters["max_active_flows"] = LogicalType::UBIGINT;
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(flows));
}

} // namespace duckdb
