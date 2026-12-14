#define DUCKDB_EXTENSION_MAIN

#include "packetquapture_extension.hpp"
#include "dns_analytics.hpp"
#include "flow_reader.hpp"
#include "inventory_reader.hpp"
#include "packet_readers.hpp"
#include "pcap_copy.hpp"
#include "stream_scan.hpp"
#include "traffic_analytics.hpp"

#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {
namespace {

static void LoadInternal(ExtensionLoader &loader) {
	RegisterPcapCopy(loader);
	loader.SetDescription("Query PCAP and PCAPNG packet captures directly from DuckDB");
	RegisterPacketReaders(loader);
	RegisterStreamReaders(loader);
	RegisterTlsReader(loader);
	RegisterFlowReader(loader);
	RegisterInventoryReader(loader);
	RegisterTrafficAnalytics(loader);
	RegisterDnsAnalytics(loader);
}

} // namespace

void PacketquaptureExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}

std::string PacketquaptureExtension::Name() {
	return "packetquapture";
}

std::string PacketquaptureExtension::Version() const {
#ifdef EXT_VERSION_PACKETQUAPTURE
	return EXT_VERSION_PACKETQUAPTURE;
#else
	return "";
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_CPP_EXTENSION_ENTRY(packetquapture, loader) {
	duckdb::LoadInternal(loader);
}
}
