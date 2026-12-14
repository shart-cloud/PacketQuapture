#pragma once

#include "capture_bind.hpp"
#include "dns_tcp_framer.hpp"
#include "scan_budget.hpp"
#include "tcp_reassembly.hpp"
#include "tls_handshake.hpp"

#include <atomic>
#include <vector>

namespace duckdb {

class ExtensionLoader;

constexpr column_t CONNECTION_COLUMN_COUNT = 8;

struct StreamGlobalState : public CaptureGlobalState {
	StreamGlobalState(ClientContext &context, const PcapBindData &bind);
	idx_t MaxThreads() const override {
		return max_workers;
	}
	unique_ptr<StreamReservation> Admit();
	void Drained();

	FileScheduler scheduler;
	const idx_t file_count;
	shared_ptr<StreamQueryBudget> budget;
	unique_ptr<StreamReservation> initial;
	mutex lock;
	std::atomic<idx_t> drained {0};
	idx_t max_workers = 1, admitted = 0;
	vector<column_t> columns;
	CaptureScanOptions options;
};

struct StreamEvent {
	bool tcp = false;
	packetquapture::TcpStream stream;
	PacketRecord datagram;
};

struct StreamScanState : public LocalTableFunctionState {
	// Destroy all worker buffers before releasing the reservation.
	unique_ptr<StreamReservation> reservation;
	idx_t file_index = 0, stream_index = 0;
	bool file_finished = false, initialized = false;
	string filename;
	unique_ptr<CaptureReader> reader;
	PacketRecord record; // reused for every packet
	StreamEvent event;   // reused for every event, so its buffers are too
	packetquapture::TcpReassembler reassembler;
	std::vector<packetquapture::TcpStream> streams;
	idx_t pending_index = 0;
	std::vector<packetquapture::TcpDnsMessage> pending;

	// read_tls pairs the two directions of a connection, which the transport core
	// finishes independently, so rows can outlive the stream that produced them.
	// The file they belong to is held with them.
	packetquapture::TlsHandshakeAssembler tls_assembler;
	// Whether tls_assembler hashes certificates, decided on the first scan call.
	bool tls_configured = false, tls_digest = false;
	std::vector<packetquapture::TlsHandshake> tls_pending;
	idx_t tls_pending_index = 0;
	string tls_pending_filename, tls_open_filename;
	idx_t tls_pending_file_index = 0, tls_open_file_index = 0;
	bool tls_drained = false;
};

unique_ptr<LocalTableFunctionState> StreamInitLocal(ExecutionContext &, TableFunctionInitInput &,
                                                    GlobalTableFunctionState *);
bool AdmitStreamWorker(StreamGlobalState &global, StreamScanState &state);
void ReleaseStreamWorker(const PcapBindData &bind, StreamScanState &state);
bool NextStreamEvent(ClientContext &context, const PcapBindData &bind, StreamGlobalState &global,
                     StreamScanState &state, StreamEvent &out);
void SetConnectionValue(Vector &vector, idx_t row, column_t column, const string &filename,
                        const packetquapture::TcpFlowKey &key);
packetquapture::TlsHandshakeAssembler NewTlsAssembler(bool digest);

void RegisterStreamReaders(ExtensionLoader &loader);
void RegisterTlsReader(ExtensionLoader &loader);

} // namespace duckdb
