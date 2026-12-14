#include "stream_scan.hpp"
#include "capture_vectors.hpp"

#include "duckdb/common/multi_file/multi_file_reader.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {

StreamGlobalState::StreamGlobalState(ClientContext &context, const PcapBindData &bind)
    : scheduler(bind.selected_indices.size()), file_count(bind.selected_indices.size()) {
	budget = context.registered_state->GetOrCreate<StreamQueryBudget>("packetquapture_stream_budget", context);
	if (bind.stream_plan) {
		bind.stream_plan->sealed.store(true);
		PQ_ASSERT(bind.stream_plan->scans.load() > 0); // bind registered this scan
		max_workers = MaxValue<idx_t>(1, budget->Slots() / bind.stream_plan->scans.load());
	}
	max_workers = MinValue<idx_t>(max_workers, MaxValue<idx_t>(1, file_count));
	if (file_count) {
		initial = make_uniq<StreamReservation>(budget);
		if (!initial->Acquired()) {
			throw OutOfMemoryException("PacketQuapture cannot reserve %llu MiB for a stream worker. "
			                           "Increase packetquapture_stream_memory_mb or memory_limit; "
			                           "all stream scans in this query share the budget.",
			                           STREAM_WORKER_BYTES / (1024 * 1024));
		}
	}
}

unique_ptr<StreamReservation> StreamGlobalState::Admit() {
	lock_guard<mutex> guard(lock);
	if (admitted >= max_workers) {
		return nullptr;
	}
	++admitted;
	PQ_ASSERT(admitted <= max_workers);
	if (initial) {
		return std::move(initial);
	}
	auto result = make_uniq<StreamReservation>(budget);
	if (!result->Acquired()) {
		// The slot goes back, so a later worker can still try the budget.
		--admitted;
		return nullptr;
	}
	return result;
}

void StreamGlobalState::Drained() {
	if (drained.fetch_add(1, std::memory_order_relaxed) + 1 == file_count) {
		progress.Finish();
	}
}

unique_ptr<LocalTableFunctionState> StreamInitLocal(ExecutionContext &, TableFunctionInitInput &,
                                                    GlobalTableFunctionState *) {
	// Defer optional admission to execution. Pipeline initialization may interleave;
	// the plan-wide worker ceiling also leaves capacity for later scans.
	return make_uniq<StreamScanState>();
}

static packetquapture::TcpFlowKey FlowKey(const PacketRecord &record) {
	packetquapture::TcpFlowKey key;
	key.section = record.section_number;
	key.interface_id = record.interface_id;
	key.ip_version = record.decoded.ip_version;
	key.src_ip = record.decoded.src_ip;
	key.dst_ip = record.decoded.dst_ip;
	key.src_port = record.decoded.src_port;
	key.dst_port = record.decoded.dst_port;
	key.vlans = record.decoded.vlan_ids;
	return key;
}
static packetquapture::PacketStamp Stamp(const PacketRecord &record) {
	packetquapture::PacketStamp stamp;
	stamp.number = record.packet_number;
	stamp.has_timestamp = record.has_timestamp;
	stamp.timestamp = record.has_timestamp ? record.timestamp.value : 0;
	return stamp;
}
// Admits this thread as a stream worker on its first call, if the query's
// memory budget has room. Returns whether it holds a reservation and may scan.
bool AdmitStreamWorker(StreamGlobalState &global, StreamScanState &state) {
	if (!state.initialized) {
		state.initialized = true;
		if (global.file_count) {
			state.reservation = global.Admit();
		}
	}
	return state.reservation != nullptr;
}

// A worker with nothing left frees every buffer it holds, and only then its
// reservation, so memory never outlives the budget that admitted it.
void ReleaseStreamWorker(const PcapBindData &bind, StreamScanState &state) {
	std::vector<packetquapture::TcpStream>().swap(state.streams);
	std::vector<packetquapture::TcpDnsMessage>().swap(state.pending);
	std::vector<packetquapture::TlsHandshake>().swap(state.tls_pending);
	state.tls_assembler = packetquapture::TlsHandshakeAssembler();
	state.tls_configured = false; // a later call configures it again
	state.reassembler = packetquapture::TcpReassembler(bind.stream_limits);
	state.record = PacketRecord();
	state.event = StreamEvent();
	state.reservation.reset();
}

// Shared capture iteration and transport lifecycle for every stream-level consumer.
// Each pass hands out a stream, reads one record, finishes one flow at end of
// file, or claims the next file, so it is bounded by records plus flows plus files.
bool NextStreamEvent(ClientContext &context, const PcapBindData &bind, StreamGlobalState &global,
                     StreamScanState &state, StreamEvent &event) {
	while (true) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		if (state.stream_index < state.streams.size()) {
			event.tcp = true;
			event.stream = std::move(state.streams[state.stream_index++]);
			event.stream.stream_id = StreamScanId(event.stream.stream_id, state.file_index, bind.files.size());
			return true;
		}
		state.streams.clear();
		state.stream_index = 0;
		if (state.file_finished) {
			if (!state.reassembler.Empty()) {
				state.streams = state.reassembler.FinishNext();
				continue;
			}
			state.reader.reset();
			state.file_finished = false;
			global.Drained();
		}
		if (!state.reader) {
			idx_t work_index;
			if (!global.scheduler.Claim(work_index)) {
				return false;
			}
			state.file_index = bind.selected_indices[work_index];
			const auto &file = bind.files[state.file_index];
			state.filename = file.path;
			state.reassembler = packetquapture::TcpReassembler(bind.stream_limits);
			state.reader = make_uniq<CaptureReader>(context, file, global.options, &global.progress, work_index);
		}
		auto &record = state.record;
		if (!state.reader->Next(record)) {
			state.file_finished = true;
			continue;
		}
		if (!record.selected) {
			continue;
		}
		const auto &packet = record.decoded;
		if (packet.tcp) {
			state.streams = state.reassembler.Add(
			    FlowKey(record), packet.tcp_seq, static_cast<uint8_t>(packet.tcp_flags), record.transport_data.data(),
			    record.transport_data.size(), packet.payload_declared_length, Stamp(record));
		} else {
			event.tcp = false;
			// A swap, not a move, so both records keep their buffers.
			std::swap(event.datagram, record);
			return true;
		}
	}
}

// read_dns_messages's own columns, one per line so each name sits beside its type.

static void DnsMessagesSchema(vector<LogicalType> &types, vector<string> &names) {
	types.clear();
	names.clear();
	auto column = [&](const char *name, const LogicalType &type) {
		names.emplace_back(name);
		types.push_back(type);
	};
	column("filename", LogicalType::VARCHAR);
	column("section_number", LogicalType::UINTEGER);
	column("interface_id", LogicalType::UINTEGER);
	column("ip_version", LogicalType::UTINYINT);
	column("src_ip", LogicalType::VARCHAR);
	column("dst_ip", LogicalType::VARCHAR);
	column("src_port", LogicalType::USMALLINT);
	column("dst_port", LogicalType::USMALLINT);
	column("transport", LogicalType::VARCHAR);
	column("stream_id", LogicalType::UBIGINT);
	column("message_number", LogicalType::UBIGINT);
	column("first_packet_number", LogicalType::UBIGINT);
	column("last_packet_number", LogicalType::UBIGINT);
	column("first_timestamp", LogicalType::TIMESTAMP);
	column("last_timestamp", LogicalType::TIMESTAMP);
	column("tcp_sequence", LogicalType::UINTEGER);
	column("reassembly_status", LogicalType::VARCHAR);
	column("reassembly_error", LogicalType::VARCHAR);
	column("message_data", LogicalType::BLOB);
	column("vlan_ids", LogicalType::LIST(LogicalType::USMALLINT));
}

static unique_ptr<FunctionData> DnsMessagesBind(ClientContext &context, TableFunctionBindInput &input,
                                                vector<LogicalType> &types, vector<string> &names) {
	auto result = PcapBind(context, input, types, names);
	BindStreamOptions(*result, input);
	DnsMessagesSchema(types, names);
	AppendDnsColumns(types, names);
	result->Cast<PcapBindData>().types = types;
	result->Cast<PcapBindData>().stream_plan =
	    context.registered_state->GetOrCreate<StreamPlanRegistry>("packetquapture_stream_plans")->Register();
	return result;
}

static unique_ptr<GlobalTableFunctionState> DnsMessagesInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<PcapBindData>();
	auto state = make_uniq<StreamGlobalState>(context, bind);
	state->progress.Initialize(context, bind.SelectedFiles(), true, bind.compression);
	state->columns = input.column_ids;
	state->options.compression = bind.compression;
	state->options.reassemble_dns = true;
	state->options.decode_depth = packetquapture::DecodeDepth::TRANSPORT;
	for (const auto column : state->columns) {
		if (column >= MESSAGE_DNS_COLUMN_BEGIN && column < MESSAGE_DNS_COLUMN_END) {
			state->options.decode_dns = true; // dns_* columns are projected, so messages are parsed
		}
	}
	return std::move(state);
}

// The first columns of every stream-level reader: the file, then the connection
// as the transport core keyed it.
void SetConnectionValue(Vector &vector, idx_t row, column_t column, const string &filename,
                        const packetquapture::TcpFlowKey &key) {
	PQ_ASSERT(column < CONNECTION_COLUMN_COUNT);
	switch (column) {
	case 0:
		SetStringCell(vector, row, filename);
		break;
	case 1:
		SetDecodedScalar(vector, row, key.section);
		break;
	case 2:
		SetDecodedScalar(vector, row, key.interface_id);
		break;
	case 3:
		SetDecodedScalar(vector, row, key.ip_version);
		break;
	case 4:
		SetIpCell(vector, row, key.src_ip, key.ip_version);
		break;
	case 5:
		SetIpCell(vector, row, key.dst_ip, key.ip_version);
		break;
	case 6:
		SetDecodedScalar(vector, row, key.src_port);
		break;
	default:
		SetDecodedScalar(vector, row, key.dst_port);
		break;
	}
}

static void SetMessageValue(Vector &vector, idx_t row, column_t column, const string &filename,
                            const packetquapture::TcpDnsMessage &message, const PacketRecord &dns_record) {
	const auto &key = message.key;
	if (column >= MESSAGE_DNS_COLUMN_BEGIN && column < MESSAGE_DNS_COLUMN_END) {
		SetRecordValue(vector, row, column - MESSAGE_DNS_COLUMN_BEGIN + DNS_COLUMN_BEGIN, dns_record);
		return;
	}
	if (column < CONNECTION_COLUMN_COUNT) {
		SetConnectionValue(vector, row, column, filename, key);
		return;
	}
	switch (column) {
	case 8:
		if (message.tcp) {
			SetStringCell(vector, row, "tcp", 3);
		} else {
			SetStringCell(vector, row, "udp", 3);
		}
		break;
	case 9:
		SetOptionalScalar(vector, row, message.tcp, message.stream_id);
		break;
	case 10:
		SetOptionalScalar(vector, row, message.message_number != 0, message.message_number);
		break;
	case 11:
		SetDecodedScalar(vector, row, message.first.number);
		break;
	case 12:
		SetDecodedScalar(vector, row, message.last.number);
		break;
	case 13:
	case 14: {
		const auto &stamp = column == 13 ? message.first : message.last;
		SetOptionalScalar(vector, row, stamp.has_timestamp, timestamp_t(stamp.timestamp));
		break;
	}
	case 15:
		if (message.tcp && (message.status == packetquapture::DnsFrameStatus::COMPLETE ||
		                    message.status == packetquapture::DnsFrameStatus::INCOMPLETE ||
		                    message.status == packetquapture::DnsFrameStatus::INVALID)) {
			SetDecodedScalar(vector, row, message.sequence);
		} else {
			FlatVector::SetNull(vector, row, true);
		}
		break;
	case 16:
		SetStringCell(vector, row, packetquapture::DnsFrameStatusName(message.status));
		break;
	case 17:
		SetOptionalText(vector, row, message.error);
		break;
	case 18:
		if (message.status != packetquapture::DnsFrameStatus::COMPLETE) {
			FlatVector::SetNull(vector, row, true);
		} else if (message.data.empty()) {
			SetStringCell(vector, row, "", 0);
		} else {
			SetStringCell(vector, row, reinterpret_cast<const char *>(message.data.data()), message.data.size());
		}
		break;
	case 19:
		SetScalarListCell(vector, row, key.vlans.data(), key.vlans.size());
		break;
	default:
		throw InternalException("Unexpected read_dns_messages column id %d", column);
	}
}

static void DnsMessagesScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &bind = input.bind_data->Cast<PcapBindData>();
	auto &global = input.global_state->Cast<StreamGlobalState>();
	auto &state = input.local_state->Cast<StreamScanState>();
	if (!AdmitStreamWorker(global, state)) {
		return;
	}
	idx_t count = 0, output_bytes = 0;
	while (count < STANDARD_VECTOR_SIZE && output_bytes < STREAM_OUTPUT_BATCH_BYTES) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		if (state.pending_index < state.pending.size()) {
			const auto &message = state.pending[state.pending_index++];
			PacketRecord dns_record;
			if (global.options.decode_dns) {
				if (message.status == packetquapture::DnsFrameStatus::COMPLETE) {
					dns_record.dns = packetquapture::DecodeDns(message.data.data(), message.data.size());
				} else {
					dns_record.dns.error = message.error;
				}
			}
			for (idx_t i = 0; i < global.columns.size(); ++i) {
				if (!bind.SetPartition(output.data[i], count, global.columns[i], state.file_index)) {
					SetMessageValue(output.data[i], count, global.columns[i], state.filename, message, dns_record);
				}
			}
			output_bytes += ROW_BASE_BYTES + state.filename.size() + message.data.size() * PAYLOAD_COPIES;
			output_bytes += (dns_record.dns.questions.size() + dns_record.dns.answers.size() +
			                 dns_record.dns.authorities.size() + dns_record.dns.additionals.size()) *
			                DNS_RECORD_BYTES;
			++count;
			continue;
		}
		state.pending.clear();
		state.pending_index = 0;
		auto &event = state.event;
		if (!NextStreamEvent(context, bind, global, state, event)) {
			break;
		}
		if (event.tcp) {
			state.pending = packetquapture::FrameTcpDns(event.stream);
		} else {
			const auto &record = event.datagram;
			const auto &packet = record.decoded;
			packetquapture::TcpDnsMessage message;
			message.key = FlowKey(record);
			message.tcp = false;
			message.first = message.last = Stamp(record);
			message.message_number = 1;
			if (packet.payload_length == packet.payload_declared_length) {
				message.status = packetquapture::DnsFrameStatus::COMPLETE;
				message.data.assign(record.transport_data.begin(), record.transport_data.end());
			} else {
				message.status = packetquapture::DnsFrameStatus::INCOMPLETE;
				message.error = "truncated UDP DNS payload";
				message.message_number = 0;
			}
			state.pending.push_back(std::move(message));
		}
	}
	output.SetCardinality(count);
	if (!count) {
		ReleaseStreamWorker(bind, state);
	}
}

// read_tls reports one row per handshake, pairing the two directions of a
// connection so the offered name and the selected parameters arrive together.
// The key is oriented client to server whichever direction was captured.

static LogicalType MakeTcpChunkType() {
	return LogicalType::STRUCT({{"offset", LogicalType::UINTEGER},
	                            {"tcp_sequence", LogicalType::UINTEGER},
	                            {"data", LogicalType::BLOB},
	                            {"first_packet_number", LogicalType::UBIGINT},
	                            {"last_packet_number", LogicalType::UBIGINT}});
}
// Built once: rows ask for it per cell, and a STRUCT type allocates.
static const LogicalType &TcpChunkType() {
	static const LogicalType type = MakeTcpChunkType();
	return type;
}
static LogicalType MakeTcpGapType() {
	return LogicalType::STRUCT({{"offset", LogicalType::UINTEGER}, {"length", LogicalType::UINTEGER}});
}
// Built once: rows ask for it per cell, and a STRUCT type allocates.
static const LogicalType &TcpGapType() {
	static const LogicalType type = MakeTcpGapType();
	return type;
}
// read_tcp_streams's schema, one column per line so each name sits beside its type.
static void TcpStreamsSchema(vector<LogicalType> &types, vector<string> &names) {
	types.clear();
	names.clear();
	auto column = [&](const char *name, const LogicalType &type) {
		names.emplace_back(name);
		types.push_back(type);
	};
	column("filename", LogicalType::VARCHAR);
	column("section_number", LogicalType::UINTEGER);
	column("interface_id", LogicalType::UINTEGER);
	column("ip_version", LogicalType::UTINYINT);
	column("src_ip", LogicalType::VARCHAR);
	column("dst_ip", LogicalType::VARCHAR);
	column("src_port", LogicalType::USMALLINT);
	column("dst_port", LogicalType::USMALLINT);
	column("stream_id", LogicalType::UBIGINT);
	column("tcp_sequence", LogicalType::UINTEGER);
	column("syn_seen", LogicalType::BOOLEAN);
	column("fin_seen", LogicalType::BOOLEAN);
	column("reset_seen", LogicalType::BOOLEAN);
	column("finalized_by", LogicalType::VARCHAR);
	column("reassembly_status", LogicalType::VARCHAR);
	column("reassembly_error", LogicalType::VARCHAR);
	column("first_packet_number", LogicalType::UBIGINT);
	column("last_packet_number", LogicalType::UBIGINT);
	column("first_timestamp", LogicalType::TIMESTAMP);
	column("last_timestamp", LogicalType::TIMESTAMP);
	column("expected_bytes", LogicalType::UINTEGER);
	column("captured_bytes", LogicalType::UINTEGER);
	column("has_gaps", LogicalType::BOOLEAN);
	column("stream_data", LogicalType::BLOB);
	column("chunks", LogicalType::LIST(TcpChunkType()));
	column("gaps", LogicalType::LIST(TcpGapType()));
	column("vlan_ids", LogicalType::LIST(LogicalType::USMALLINT));
}

static unique_ptr<FunctionData> TcpStreamsBind(ClientContext &context, TableFunctionBindInput &input,
                                               vector<LogicalType> &types, vector<string> &names) {
	auto result = PcapBind(context, input, types, names);
	BindStreamOptions(*result, input);
	TcpStreamsSchema(types, names);
	result->Cast<PcapBindData>().types = types;
	result->Cast<PcapBindData>().stream_plan =
	    context.registered_state->GetOrCreate<StreamPlanRegistry>("packetquapture_stream_plans")->Register();
	return result;
}
static unique_ptr<GlobalTableFunctionState> TcpStreamsInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<PcapBindData>();
	auto state = make_uniq<StreamGlobalState>(context, bind);
	state->progress.Initialize(context, bind.SelectedFiles(), true, bind.compression);
	state->columns = input.column_ids;
	state->options.compression = bind.compression;
	state->options.reassemble_tcp = true;
	state->options.decode_depth = packetquapture::DecodeDepth::TRANSPORT;
	return std::move(state);
}
// The captured runs of a stream, each with the packets that carried it.
static void SetTcpChunks(Vector &vector, idx_t row, const packetquapture::TcpStream &stream) {
	duckdb::vector<Value> values;
	for (const auto &chunk : stream.chunks) {
		const auto stamps = chunk.Provenance(0, chunk.data.size());
		values.push_back(
		    Value::STRUCT(TcpChunkType(), {Value::UINTEGER(chunk.offset), Value::UINTEGER(chunk.sequence),
		                                   Value::BLOB(chunk.data.data(), chunk.data.size()),
		                                   Value::UBIGINT(stamps.first.number), Value::UBIGINT(stamps.second.number)}));
	}
	vector.SetValue(row, Value::LIST(TcpChunkType(), values));
}

static void SetTcpGaps(Vector &vector, idx_t row, const packetquapture::TcpStream &stream) {
	duckdb::vector<Value> values;
	for (const auto &gap : stream.gaps) {
		values.push_back(Value::STRUCT(TcpGapType(), {Value::UINTEGER(gap.offset), Value::UINTEGER(gap.length)}));
	}
	vector.SetValue(row, Value::LIST(TcpGapType(), values));
}

// What was captured of a stream: its packets, bytes, gaps and VLANs.
static void SetStreamCaptureValue(Vector &vector, idx_t row, column_t column, const packetquapture::TcpStream &stream) {
	switch (column) {
	case 16:
		SetDecodedScalar(vector, row, stream.first.number);
		break;
	case 17:
		SetDecodedScalar(vector, row, stream.last.number);
		break;
	case 18:
	case 19: {
		const auto &stamp = column == 18 ? stream.first : stream.last;
		SetOptionalScalar(vector, row, stamp.has_timestamp, timestamp_t(stamp.timestamp));
		break;
	}
	case 20:
		SetDecodedScalar(vector, row, stream.expected_bytes);
		break;
	case 21:
		SetDecodedScalar(vector, row, stream.captured_bytes);
		break;
	case 22:
		SetDecodedScalar(vector, row, !stream.gaps.empty());
		break;
	case 23:
		if (!stream.gaps.empty() || stream.chunks.empty()) {
			FlatVector::SetNull(vector, row, true);
		} else {
			const auto &bytes = stream.chunks[0].data;
			SetStringCell(vector, row, reinterpret_cast<const char *>(bytes.data()), bytes.size());
		}
		break;
	case 24:
		SetTcpChunks(vector, row, stream);
		break;
	case 25:
		SetTcpGaps(vector, row, stream);
		break;
	case 26:
		SetScalarListCell(vector, row, stream.key.vlans.data(), stream.key.vlans.size());
		break;
	default:
		throw InternalException("Unexpected read_tcp_streams column id %d", column);
	}
}

static void SetStreamValue(Vector &vector, idx_t row, column_t column, const string &filename,
                           const packetquapture::TcpStream &stream) {
	const auto &key = stream.key;
	const bool failed = stream.status == packetquapture::TcpStreamStatus::CONFLICT ||
	                    stream.status == packetquapture::TcpStreamStatus::LIMIT;
	if (failed && (column == 9 || (column >= 20 && column <= 25))) {
		FlatVector::SetNull(vector, row, true);
		return;
	}
	if (column < CONNECTION_COLUMN_COUNT) {
		SetConnectionValue(vector, row, column, filename, key);
		return;
	}
	switch (column) {
	case 8:
		SetDecodedScalar(vector, row, stream.stream_id);
		break;
	case 9:
		SetDecodedScalar(vector, row, stream.sequence);
		break;
	case 10:
		SetDecodedScalar(vector, row, stream.syn_seen);
		break;
	case 11:
		SetDecodedScalar(vector, row, stream.fin_seen);
		break;
	case 12:
		SetDecodedScalar(vector, row, stream.finalized_by == "reset");
		break;
	case 13:
		SetStringCell(vector, row, stream.finalized_by);
		break;
	case 14:
		SetStringCell(vector, row, packetquapture::TcpStreamStatusName(stream.status));
		break;
	case 15:
		SetOptionalText(vector, row, stream.error);
		break;
	default:
		SetStreamCaptureValue(vector, row, column, stream);
		break;
	}
}
static void TcpStreamsScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &bind = input.bind_data->Cast<PcapBindData>();
	auto &global = input.global_state->Cast<StreamGlobalState>();
	auto &state = input.local_state->Cast<StreamScanState>();
	if (!AdmitStreamWorker(global, state)) {
		return;
	}
	idx_t count = 0, output_bytes = 0;
	while (count < STANDARD_VECTOR_SIZE && output_bytes < STREAM_OUTPUT_BATCH_BYTES) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		auto &event = state.event;
		if (!NextStreamEvent(context, bind, global, state, event)) {
			break;
		}
		for (idx_t i = 0; i < global.columns.size(); ++i) {
			if (!bind.SetPartition(output.data[i], count, global.columns[i], state.file_index)) {
				SetStreamValue(output.data[i], count, global.columns[i], state.filename, event.stream);
			}
		}
		output_bytes += ROW_BASE_BYTES + state.filename.size() + event.stream.captured_bytes * PAYLOAD_COPIES +
		                (event.stream.chunks.size() + event.stream.gaps.size()) * ROW_BASE_BYTES;
		++count;
	}
	output.SetCardinality(count);
	if (!count) {
		ReleaseStreamWorker(bind, state);
	}
}

void RegisterStreamReaders(ExtensionLoader &loader) {
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("packetquapture_stream_memory_mb",
	                        "Query-wide stream-worker admission budget in MiB, capped at half memory_limit",
	                        LogicalType::UBIGINT, Value::UBIGINT(512));
	TableFunction messages("read_dns_messages", {LogicalType::VARCHAR}, DnsMessagesScan, BindCapture<DnsMessagesBind>,
	                       DnsMessagesInit, StreamInitLocal);
	messages.projection_pushdown = true;
	messages.table_scan_progress = CaptureScanProgress;
	messages.pushdown_complex_filter = PruneCaptureFiles;
	AddCaptureOptions(messages);
	messages.named_parameters["tcp_idle_timeout"] = LogicalType::INTERVAL;
	// Segment-level predicates could remove bytes required to reconstruct a matching message.
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(messages));
	TableFunction streams("read_tcp_streams", {LogicalType::VARCHAR}, TcpStreamsScan, BindCapture<TcpStreamsBind>,
	                      TcpStreamsInit, StreamInitLocal);
	streams.projection_pushdown = true;
	streams.table_scan_progress = CaptureScanProgress;
	streams.pushdown_complex_filter = PruneCaptureFiles;
	AddCaptureOptions(streams);
	streams.named_parameters["tcp_idle_timeout"] = LogicalType::INTERVAL;
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(streams));
}

} // namespace duckdb
