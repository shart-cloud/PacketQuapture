#include "capture_vectors.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/vector.hpp"

#include <cstdio>

namespace duckdb {
namespace {

static LogicalType MakeDnsQuestionType() {
	return LogicalType::STRUCT(
	    {{"name", LogicalType::VARCHAR}, {"type", LogicalType::USMALLINT}, {"class", LogicalType::USMALLINT}});
}

static LogicalType MakeDnsRecordType() {
	return LogicalType::STRUCT({{"name", LogicalType::VARCHAR},
	                            {"type", LogicalType::USMALLINT},
	                            {"class", LogicalType::USMALLINT},
	                            {"ttl", LogicalType::UINTEGER},
	                            {"value", LogicalType::VARCHAR},
	                            {"data", LogicalType::BLOB}});
}

} // namespace

// Built once: rows ask for it per cell, and a STRUCT type allocates.
const LogicalType &DnsQuestionType() {
	static const LogicalType type = MakeDnsQuestionType();
	return type;
}

// Built once: rows ask for it per cell, and a STRUCT type allocates.
const LogicalType &DnsRecordType() {
	static const LogicalType type = MakeDnsRecordType();
	return type;
}

void AppendDnsColumns(vector<LogicalType> &types, vector<string> &names) {
	const vector<string> dns_names = {"dns_valid",          "dns_id",        "dns_response",      "dns_opcode",
	                                  "dns_rcode",          "dns_truncated", "dns_question_name", "dns_question_type",
	                                  "dns_question_class", "dns_questions", "dns_answers",       "dns_authorities",
	                                  "dns_additionals",    "dns_error"};
	const vector<LogicalType> dns_types = {LogicalType::BOOLEAN,
	                                       LogicalType::USMALLINT,
	                                       LogicalType::BOOLEAN,
	                                       LogicalType::UTINYINT,
	                                       LogicalType::UTINYINT,
	                                       LogicalType::BOOLEAN,
	                                       LogicalType::VARCHAR,
	                                       LogicalType::USMALLINT,
	                                       LogicalType::USMALLINT,
	                                       LogicalType::LIST(DnsQuestionType()),
	                                       LogicalType::LIST(DnsRecordType()),
	                                       LogicalType::LIST(DnsRecordType()),
	                                       LogicalType::LIST(DnsRecordType()),
	                                       LogicalType::VARCHAR};
	names.insert(names.end(), dns_names.begin(), dns_names.end());
	types.insert(types.end(), dns_types.begin(), dns_types.end());
}

void SetStringCell(Vector &vector, idx_t row, const char *data, idx_t length) {
	PQ_ASSERT(vector.GetType().InternalType() == PhysicalType::VARCHAR);
	if (length == 0) {
		data = ""; // an empty packet_data vector has no buffer
	}
	FlatVector::SetNull(vector, row, false);
	FlatVector::GetData<string_t>(vector)[row] = StringVector::AddStringOrBlob(vector, data, length);
}
void SetStringCell(Vector &vector, idx_t row, const string &text) {
	SetStringCell(vector, row, text.data(), text.size());
}
// A text cell that is NULL when empty, as error columns are.
void SetOptionalText(Vector &vector, idx_t row, const string &text) {
	if (text.empty()) {
		FlatVector::SetNull(vector, row, true);
	} else {
		SetStringCell(vector, row, text);
	}
}

static const char HEX_DIGITS[] = "0123456789abcdef";

// Formats into buffer, which holds at least 18 bytes, and returns the length.
// Written digit by digit: four snprintf calls per packet were a visible share of
// a read_packets scan.
static idx_t FormatMac(const std::array<uint8_t, 6> &address, char *buffer) {
	idx_t length = 0;
	for (idx_t i = 0; i < address.size(); ++i) {
		if (i > 0) {
			buffer[length++] = ':';
		}
		buffer[length++] = HEX_DIGITS[address[i] >> 4U];
		buffer[length++] = HEX_DIGITS[address[i] & 0x0FU];
	}
	PQ_ASSERT(length == 17);
	return length;
}

// Formats into buffer, which holds at least 40 bytes, and returns the length:
// dotted IPv4, or IPv6 as eight four-digit groups, uncompressed.
static idx_t FormatIp(const std::array<uint8_t, 16> &address, uint8_t version, char *buffer) {
	idx_t length = 0;
	if (version == 4) {
		for (idx_t i = 0; i < 4; ++i) {
			if (i > 0) {
				buffer[length++] = '.';
			}
			const auto byte = address[i];
			if (byte >= 100) {
				buffer[length++] = static_cast<char>('0' + byte / 100);
			}
			if (byte >= 10) {
				buffer[length++] = static_cast<char>('0' + byte / 10 % 10);
			}
			buffer[length++] = static_cast<char>('0' + byte % 10);
		}
		PQ_ASSERT(length >= 7 && length <= 15);
		return length;
	}
	for (idx_t i = 0; i < 16; ++i) {
		if (i > 0 && i % 2 == 0) {
			buffer[length++] = ':';
		}
		buffer[length++] = HEX_DIGITS[address[i] >> 4U];
		buffer[length++] = HEX_DIGITS[address[i] & 0x0FU];
	}
	PQ_ASSERT(length == 39);
	return length;
}

void SetMacCell(Vector &vector, idx_t row, const std::array<uint8_t, 6> &address) {
	char buffer[18];
	SetStringCell(vector, row, buffer, FormatMac(address, buffer));
}

void SetIpCell(Vector &vector, idx_t row, const std::array<uint8_t, 16> &address, uint8_t version) {
	char buffer[40];
	SetStringCell(vector, row, buffer, FormatIp(address, version, buffer));
}


void SetOutputValue(Vector &vector, idx_t row, column_t column_id, const PacketRecord &record) {
	switch (column_id) {
	case 0:
		SetStringCell(vector, row, record.filename);
		break;
	case 1:
		SetDecodedScalar(vector, row, record.packet_number);
		break;
	case 2:
		if (record.has_timestamp) {
			SetDecodedScalar(vector, row, record.timestamp);
		} else {
			FlatVector::SetNull(vector, row, true);
		}
		break;
	case 3:
		SetDecodedScalar(vector, row, record.captured_length);
		break;
	case 4:
		SetDecodedScalar(vector, row, record.original_length);
		break;
	case 5:
		SetDecodedScalar(vector, row, record.link_type);
		break;
	case 6:
		SetDecodedScalar(vector, row, record.interface_id);
		break;
	case 7:
		SetDecodedScalar(vector, row, record.packet_offset);
		break;
	case 8:
		if (record.format == CaptureFormat::PCAP) {
			SetStringCell(vector, row, "pcap", 4);
		} else {
			SetStringCell(vector, row, "pcapng", 6);
		}
		break;
	case 9:
		SetStringCell(vector, row, reinterpret_cast<const char *>(record.packet_data.data()),
		              record.packet_data.size());
		break;
	case 10:
		SetDecodedScalar(vector, row, record.section_number);
		break;
	default:
		throw InternalException("Unexpected read_pcap column id %d", column_id);
	}
}

// Ethernet and IP header fields.
static void SetLinkNetworkValue(Vector &vector, idx_t row, column_t column,
                                const packetquapture::DecodedPacket &packet) {
	PQ_ASSERT(column >= PACKET_COLUMN_COUNT && column < TRANSPORT_COLUMNS_BEGIN);
	switch (column) {
	case 11:
		SetMacCell(vector, row, packet.src_mac);
		break;
	case 12:
		SetMacCell(vector, row, packet.dst_mac);
		break;
	case 13:
		SetDecodedScalar(vector, row, packet.ether_type);
		break;
	case 14:
		SetScalarListCell(vector, row, packet.vlan_ids.data(), packet.vlan_ids.size());
		break;
	case 15:
		SetDecodedScalar(vector, row, packet.ip_version);
		break;
	case 16:
		SetIpCell(vector, row, packet.src_ip, packet.ip_version);
		break;
	case 17:
		SetIpCell(vector, row, packet.dst_ip, packet.ip_version);
		break;
	case 18:
		SetDecodedScalar(vector, row, packet.ip_protocol);
		break;
	case 19:
		SetDecodedScalar(vector, row, packet.ip_ttl);
		break;
	case 20:
		SetDecodedScalar(vector, row, packet.ip_fragment_offset);
		break;
	case 21:
		SetDecodedScalar(vector, row, packet.ip_more_fragments);
		break;
	case 22:
		SetDecodedScalar(vector, row, packet.ip_id);
		break;
	default:
		throw InternalException("Unexpected read_packets column id %d", column);
	}
}

// TCP and UDP header fields and the payload's place in the packet.
static void SetTransportValue(Vector &vector, idx_t row, column_t column, const packetquapture::DecodedPacket &packet) {
	PQ_ASSERT(column >= TRANSPORT_COLUMNS_BEGIN && column < TCP_FLAG_COLUMNS_BEGIN);
	switch (column) {
	case 23:
		SetDecodedScalar(vector, row, packet.src_port);
		break;
	case 24:
		SetDecodedScalar(vector, row, packet.dst_port);
		break;
	case 25:
		SetDecodedScalar(vector, row, packet.tcp_flags);
		break;
	case 26:
		SetDecodedScalar(vector, row, packet.tcp_seq);
		break;
	case 27:
		SetDecodedScalar(vector, row, packet.tcp_ack);
		break;
	case 28:
		SetDecodedScalar(vector, row, packet.tcp_header_length);
		break;
	case 29:
		SetDecodedScalar(vector, row, packet.udp_length);
		break;
	case 30:
		SetDecodedScalar(vector, row, packet.payload_offset);
		break;
	case 31:
		SetDecodedScalar(vector, row, packet.payload_length);
		break;
	default:
		throw InternalException("Unexpected read_packets column id %d", column);
	}
}

void SetDecodedValue(Vector &vector, idx_t row, column_t column, const packetquapture::DecodedPacket &packet) {
	// Each column needs the layer it comes from: link columns, including vlan_ids,
	// exist only for Ethernet framing; network and transport ones only once that
	// header decoded.
	bool valid = column < NETWORK_COLUMNS_BEGIN     ? packet.ethernet
	             : column < TRANSPORT_COLUMNS_BEGIN ? packet.network
	                                                : packet.transport;
	if (column >= TCP_FLAG_COLUMNS_BEGIN && column < TLS_COLUMN_BEGIN) {
		if (!packet.tcp) {
			FlatVector::SetNull(vector, row, true);
		} else {
			SetDecodedScalar(vector, row, (packet.tcp_flags & (1U << (column - TCP_FLAG_COLUMNS_BEGIN))) != 0);
		}
		return;
	}
	if (column == 22) {
		valid = valid && packet.has_ip_id;
	} else if (column >= 25 && column <= 28) {
		valid = packet.tcp;
	} else if (column == 29) {
		valid = packet.udp;
	}
	if (!valid) {
		FlatVector::SetNull(vector, row, true);
		return;
	}
	if (column < TRANSPORT_COLUMNS_BEGIN) {
		SetLinkNetworkValue(vector, row, column, packet);
	} else {
		SetTransportValue(vector, row, column, packet);
	}
}

Value DnsRecordsValue(const std::vector<packetquapture::DnsRecord> &records) {
	vector<Value> values;
	for (const auto &record : records) {
		values.push_back(Value::STRUCT(
		    DnsRecordType(),
		    {Value(record.name), Value::USMALLINT(record.type), Value::USMALLINT(record.klass),
		     Value::UINTEGER(record.ttl), record.has_text ? Value(record.text) : Value(LogicalType::VARCHAR),
		     record.data.empty() ? Value::BLOB("") : Value::BLOB(record.data.data(), record.data.size())}));
	}
	return Value::LIST(DnsRecordType(), values);
}

// A packet that carries no TLS record still produces a row: is_tls is false and
// every other column is NULL, unlike read_dns which drops non-matching packets.
void SetTlsValue(Vector &vector, idx_t row, column_t slot, const packetquapture::TlsRecord &tls) {
	switch (slot) {
	case 0:
		SetDecodedScalar(vector, row, tls.valid);
		return;
	case 1:
		if (tls.valid) {
			SetDecodedScalar(vector, row, tls.record_type);
			return;
		}
		break;
	case 2:
		if (tls.valid) {
			SetDecodedScalar(vector, row, tls.record_version);
			return;
		}
		break;
	case 3:
		if (tls.has_handshake_type) {
			SetDecodedScalar(vector, row, tls.handshake_type);
			return;
		}
		break;
	case 4:
		if (tls.has_server_name) {
			SetStringCell(vector, row, tls.server_name);
			return;
		}
		break;
	case 5:
		// Only meaningful for a ClientHello: elsewhere there is nothing whose
		// absence could be explained by the record continuing.
		if (tls.client_hello) {
			SetDecodedScalar(vector, row, tls.truncated);
			return;
		}
		break;
	default:
		throw InternalException("Unexpected TLS column slot %d", slot);
	}
	FlatVector::SetNull(vector, row, true);
}

// The dns_* columns, by position among them.
void SetDnsValue(Vector &vector, idx_t row, column_t dns_column, const packetquapture::DnsMessage &dns) {
	PQ_ASSERT(dns_column < DNS_COLUMN_COUNT);
	if (dns_column == 0) {
		SetDecodedScalar(vector, row, dns.valid);
		return;
	}
	if (dns_column == 13) {
		SetOptionalText(vector, row, dns.error);
		return;
	}
	if (!dns.valid || (dns_column >= 6 && dns_column <= 8 && dns.questions.empty())) {
		FlatVector::SetNull(vector, row, true);
		return;
	}
	switch (dns_column) {
	case 1:
		SetDecodedScalar(vector, row, dns.id);
		break;
	case 2:
		SetDecodedScalar(vector, row, dns.response);
		break;
	case 3:
		SetDecodedScalar(vector, row, dns.opcode);
		break;
	case 4:
		SetDecodedScalar(vector, row, dns.rcode);
		break;
	case 5:
		SetDecodedScalar(vector, row, dns.truncated);
		break;
	case 6:
		SetStringCell(vector, row, dns.questions[0].name);
		break;
	case 7:
		SetDecodedScalar(vector, row, dns.questions[0].type);
		break;
	case 8:
		SetDecodedScalar(vector, row, dns.questions[0].klass);
		break;
	case 9: {
		duckdb::vector<Value> questions;
		for (const auto &question : dns.questions) {
			questions.push_back(Value::STRUCT(DnsQuestionType(), {Value(question.name), Value::USMALLINT(question.type),
			                                                      Value::USMALLINT(question.klass)}));
		}
		vector.SetValue(row, Value::LIST(DnsQuestionType(), questions));
		break;
	}
	case 10:
		vector.SetValue(row, DnsRecordsValue(dns.answers));
		break;
	case 11:
		vector.SetValue(row, DnsRecordsValue(dns.authorities));
		break;
	case 12:
		vector.SetValue(row, DnsRecordsValue(dns.additionals));
		break;
	default:
		throw InternalException("Unexpected read_dns column id %d", dns_column);
	}
}

void SetRecordValue(Vector &vector, idx_t row, column_t column, const PacketRecord &record) {
	if (column < PACKET_COLUMN_COUNT) {
		SetOutputValue(vector, row, column, record);
		return;
	}
	if (column < TLS_COLUMN_BEGIN) {
		SetDecodedValue(vector, row, column, record.decoded);
		return;
	}
	if (column < DNS_COLUMN_BEGIN) {
		SetTlsValue(vector, row, column - TLS_COLUMN_BEGIN, record.tls);
		return;
	}
	SetDnsValue(vector, row, column - DNS_COLUMN_BEGIN, record.dns);
}

} // namespace duckdb
