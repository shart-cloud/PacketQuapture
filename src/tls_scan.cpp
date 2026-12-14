#include "stream_scan.hpp"
#include "capture_vectors.hpp"
#include "tls_fingerprint.hpp"
#include "tls_handshake.hpp"

#include "duckdb/common/crypto/md5.hpp"
#include "duckdb/common/multi_file/multi_file_reader.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "mbedtls_wrapper.hpp"

namespace duckdb {

static const column_t TLS_HELLO_COLUMNS_BEGIN = 15;
static const column_t TLS_LIST_COLUMNS_BEGIN = 25;
static const column_t TLS_FINGERPRINT_COLUMNS_BEGIN = 42;
static const column_t TLS_FINGERPRINT_COLUMNS_END = 50;
// Columns that hold certificate structs, with the tunnel between them.
static const column_t TLS_SERVER_CERTIFICATES = 50;
static const column_t TLS_TUNNEL = 51;
static const column_t TLS_CLIENT_CERTIFICATES = 52;
static_assert(TLS_FINGERPRINT_COLUMNS_END == TLS_SERVER_CERTIFICATES, "fingerprints precede the certificates");

// SHA-1 and SHA-256 of a certificate's DER, for the parser, which has no hash
// of its own.
static void TlsCertificateDigest(const uint8_t *der, size_t size, packetquapture::X509Certificate &out) {
	// SHA1State takes only a string; SHA256State reads the bytes in place.
	duckdb_mbedtls::MbedTlsWrapper::SHA1State sha1;
	sha1.AddString(std::string(reinterpret_cast<const char *>(der), size));
	char sha1_hex[duckdb_mbedtls::MbedTlsWrapper::SHA1_HASH_LENGTH_TEXT];
	sha1.FinishHex(sha1_hex);
	out.sha1.assign(sha1_hex, sizeof(sha1_hex));
	duckdb_mbedtls::MbedTlsWrapper::SHA256State sha256;
	sha256.AddBytes(der, size);
	char sha256_hex[duckdb_mbedtls::MbedTlsWrapper::SHA256_HASH_LENGTH_TEXT];
	sha256.FinishHex(sha256_hex);
	out.sha256.assign(sha256_hex, sizeof(sha256_hex));
}

// Hashing every certificate costs a query that asks for none, so the digest is
// supplied only when a certificate column is projected.
packetquapture::TlsHandshakeAssembler NewTlsAssembler(bool digest) {
	packetquapture::TlsHandshakeLimits limits;
	limits.certificate_digest = digest ? TlsCertificateDigest : nullptr;
	return packetquapture::TlsHandshakeAssembler(limits);
}

namespace {

static LogicalType TlsCertificateType() {
	child_list_t<LogicalType> fields;
	fields.emplace_back("subject", LogicalType::VARCHAR);
	fields.emplace_back("issuer", LogicalType::VARCHAR);
	fields.emplace_back("serial", LogicalType::VARCHAR);
	fields.emplace_back("not_before", LogicalType::TIMESTAMP);
	fields.emplace_back("not_after", LogicalType::TIMESTAMP);
	fields.emplace_back("san_dns", LogicalType::LIST(LogicalType::VARCHAR));
	fields.emplace_back("san_ip", LogicalType::LIST(LogicalType::VARCHAR));
	// JA4X and its raw form. FoxIO License 1.1; see NOTICE.
	fields.emplace_back("ja4x", LogicalType::VARCHAR);
	fields.emplace_back("ja4x_r", LogicalType::VARCHAR);
	fields.emplace_back("sha1", LogicalType::VARCHAR);
	fields.emplace_back("sha256", LogicalType::VARCHAR);
	fields.emplace_back("signature_algorithm", LogicalType::VARCHAR);
	fields.emplace_back("public_key_algorithm", LogicalType::VARCHAR);
	fields.emplace_back("public_key_bits", LogicalType::UINTEGER);
	fields.emplace_back("public_key_curve", LogicalType::VARCHAR);
	fields.emplace_back("is_ca", LogicalType::BOOLEAN);
	fields.emplace_back("path_length", LogicalType::UINTEGER);
	fields.emplace_back("key_usage", LogicalType::LIST(LogicalType::VARCHAR));
	fields.emplace_back("extended_key_usage", LogicalType::LIST(LogicalType::VARCHAR));
	fields.emplace_back("subject_key_id", LogicalType::VARCHAR);
	fields.emplace_back("authority_key_id", LogicalType::VARCHAR);
	fields.emplace_back("ocsp_urls", LogicalType::LIST(LogicalType::VARCHAR));
	fields.emplace_back("ca_issuers_urls", LogicalType::LIST(LogicalType::VARCHAR));
	fields.emplace_back("crl_urls", LogicalType::LIST(LogicalType::VARCHAR));
	fields.emplace_back("policies", LogicalType::LIST(LogicalType::VARCHAR));
	return LogicalType::STRUCT(std::move(fields));
}

// The tunnel that carried a handshake, when TLS did not begin a stream.
static LogicalType MakeTlsTunnelType() {
	child_list_t<LogicalType> fields;
	fields.emplace_back("protocol", LogicalType::VARCHAR);
	fields.emplace_back("destination", LogicalType::VARCHAR);
	fields.emplace_back("client_prefix_bytes", LogicalType::UINTEGER);
	fields.emplace_back("server_prefix_bytes", LogicalType::UINTEGER);
	return LogicalType::STRUCT(std::move(fields));
}
// Built once: rows ask for it per cell, and a STRUCT type allocates.
static const LogicalType &TlsTunnelType() {
	static const LogicalType type = MakeTlsTunnelType();
	return type;
}

// read_tls's schema, one column per line so each name sits beside its type.
static void TlsSchema(vector<LogicalType> &types, vector<string> &names) {
	const auto codes = LogicalType::LIST(LogicalType::USMALLINT);
	const auto text = LogicalType::LIST(LogicalType::VARCHAR);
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
	column("client_ip", LogicalType::VARCHAR);
	column("server_ip", LogicalType::VARCHAR);
	column("client_port", LogicalType::USMALLINT);
	column("server_port", LogicalType::USMALLINT);
	column("client_stream_id", LogicalType::UBIGINT);
	column("server_stream_id", LogicalType::UBIGINT);
	column("handshake_number", LogicalType::UBIGINT);
	column("first_packet_number", LogicalType::UBIGINT);
	column("last_packet_number", LogicalType::UBIGINT);
	column("first_timestamp", LogicalType::TIMESTAMP);
	column("last_timestamp", LogicalType::TIMESTAMP);
	column("client_hello", LogicalType::BOOLEAN);
	column("server_hello", LogicalType::BOOLEAN);
	column("tls_sni", LogicalType::VARCHAR);
	column("client_version", LogicalType::USMALLINT);
	column("negotiated_version", LogicalType::USMALLINT);
	column("cipher_suite", LogicalType::USMALLINT);
	column("session_resumed", LogicalType::BOOLEAN);
	column("reassembly_status", LogicalType::VARCHAR);
	column("reassembly_error", LogicalType::VARCHAR);
	column("vlan_ids", codes);
	column("client_cipher_suites", codes);
	column("client_cipher_suites_no_grease", codes);
	column("client_extensions", codes);
	column("client_extensions_no_grease", codes);
	column("client_supported_groups", codes);
	column("client_supported_groups_no_grease", codes);
	column("client_signature_algorithms", codes);
	column("client_signature_algorithms_no_grease", codes);
	column("client_supported_versions", codes);
	column("client_supported_versions_no_grease", codes);
	column("client_ec_point_formats", LogicalType::LIST(LogicalType::UTINYINT));
	column("client_alpn", text);
	column("client_alpn_no_grease", text);
	column("server_extensions", codes);
	column("server_extensions_no_grease", codes);
	column("server_alpn", LogicalType::VARCHAR);
	column("warnings", text);
	column("ja3", LogicalType::VARCHAR);
	column("ja3_full", LogicalType::VARCHAR);
	column("ja3s", LogicalType::VARCHAR);
	column("ja3s_full", LogicalType::VARCHAR);
	column("ja4", LogicalType::VARCHAR);
	column("ja4_r", LogicalType::VARCHAR);
	column("ja4s", LogicalType::VARCHAR);
	column("ja4s_r", LogicalType::VARCHAR);
	column("server_certificates", LogicalType::LIST(TlsCertificateType()));
	column("tunnel", TlsTunnelType());
	column("client_certificates", LogicalType::LIST(TlsCertificateType()));
}

static unique_ptr<FunctionData> TlsBind(ClientContext &context, TableFunctionBindInput &input,
                                        vector<LogicalType> &types, vector<string> &names) {
	auto result = PcapBind(context, input, types, names);
	BindStreamOptions(*result, input);
	TlsSchema(types, names);
	// The cell writers find column groups by position.
	PQ_ASSERT(names.size() == TLS_CLIENT_CERTIFICATES + 1);
	PQ_ASSERT(names[TLS_HELLO_COLUMNS_BEGIN] == "client_hello");
	PQ_ASSERT(names[TLS_LIST_COLUMNS_BEGIN] == "client_cipher_suites");
	PQ_ASSERT(names[TLS_FINGERPRINT_COLUMNS_BEGIN] == "ja3");
	PQ_ASSERT(names[TLS_SERVER_CERTIFICATES] == "server_certificates");
	PQ_ASSERT(names[TLS_TUNNEL] == "tunnel");
	PQ_ASSERT(names[TLS_CLIENT_CERTIFICATES] == "client_certificates");
	auto &bind = result->Cast<PcapBindData>();
	bind.types = types;
	bind.stream_plan =
	    context.registered_state->GetOrCreate<StreamPlanRegistry>("packetquapture_stream_plans")->Register();
	return result;
}

static unique_ptr<GlobalTableFunctionState> TlsInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<PcapBindData>();
	auto state = make_uniq<StreamGlobalState>(context, bind);
	state->progress.Initialize(context, bind.SelectedFiles(), true, bind.compression);
	state->columns = input.column_ids;
	state->options.compression = bind.compression;
	state->options.reassemble_tcp = true;
	state->options.decode_depth = packetquapture::DecodeDepth::TRANSPORT;
	return std::move(state);
}

// The first 12 hex digits of SHA-256, as JA4 truncates it. An empty list is
// written as zeros rather than the hash of nothing, as the JA4 specification
// and both FoxIO implementations do.
static string Ja4Hash12(const string &text) {
	if (text.empty()) {
		return "000000000000";
	}
	duckdb_mbedtls::MbedTlsWrapper::SHA256State sha;
	sha.AddString(text);
	char hex[duckdb_mbedtls::MbedTlsWrapper::SHA256_HASH_LENGTH_TEXT];
	sha.FinishHex(hex);
	return string(hex, 12);
}

// A hello list as a column value: NULL when the hello did not carry it, was not
// captured, or carried it malformed. With skip_grease, RFC 8701 values are dropped.
static void SetTlsCodes(Vector &vector, idx_t row, const packetquapture::TlsList<uint16_t> &list, bool skip_grease) {
	if (!list.present) {
		FlatVector::SetNull(vector, row, true);
		return;
	}
	SetScalarListCell(vector, row, list.values.data(), list.values.size(),
	                  [skip_grease](uint16_t code) { return !skip_grease || !packetquapture::IsTlsGrease(code); });
}

// ALPN identifiers are peer-supplied bytes, escaped as server names are.
static void SetTlsAlpn(Vector &vector, idx_t row, const packetquapture::TlsList<std::string> &list, bool skip_grease) {
	if (!list.present) {
		FlatVector::SetNull(vector, row, true);
		return;
	}
	SetStringListCell(
	    vector, row, list.values,
	    [skip_grease](const std::string &protocol) {
		    return !skip_grease || !packetquapture::IsTlsGreaseAlpn(protocol);
	    },
	    [](const std::string &protocol) { return packetquapture::EscapeTlsText(protocol); });
}

static Value TextList(const std::vector<std::string> &items) {
	duckdb::vector<Value> values;
	for (const auto &item : items) {
		values.push_back(Value(item));
	}
	return Value::LIST(LogicalType::VARCHAR, values);
}

// Estimated output bytes for one read_tls row. max_list_entries bounds how many
// entries a list holds, not how many bytes it produces, so the lists are
// counted: each code point lands in its list column, the no-GREASE copy and the
// JA3/JA4 raw strings, and each ALPN name is written twice and may grow
// fourfold when escaped.
static idx_t TlsRowBytes(const string &filename, const packetquapture::TlsHandshake &handshake) {
	const idx_t code_count =
	    handshake.client_cipher_suites.values.size() + handshake.client_extensions.values.size() +
	    handshake.client_supported_groups.values.size() + handshake.client_signature_algorithms.values.size() +
	    handshake.client_supported_versions.values.size() + handshake.client_ec_point_formats.values.size() +
	    handshake.server_extensions.values.size();
	idx_t alpn_bytes = 0;
	for (const auto &protocol : handshake.client_alpn.values) {
		alpn_bytes += LIST_ENTRY_BYTES + 8 * protocol.size(); // the escaped text, in two columns
	}
	for (const auto &protocol : handshake.server_alpn.values) {
		alpn_bytes += LIST_ENTRY_BYTES + 4 * protocol.size(); // the escaped text, in one column
	}
	idx_t certificate_bytes = 0;
	for (const auto *chain : {&handshake.server_certificates, &handshake.client_certificates}) {
		for (const auto &certificate : chain->values) {
			const auto &fields = certificate.fields;
			certificate_bytes += CERTIFICATE_BASE_BYTES + fields.TextBytes();
			certificate_bytes +=
			    LIST_ENTRY_BYTES * (fields.san_dns.size() + fields.san_ip.size() + fields.key_usage.size() +
			                        fields.extended_key_usage.size() + fields.ocsp_urls.size() +
			                        fields.ca_issuers_urls.size() + fields.crl_urls.size() + fields.policies.size());
		}
	}
	return ROW_BASE_BYTES + filename.size() + handshake.sni.size() + LIST_ENTRY_BYTES * code_count + alpn_bytes +
	       certificate_bytes + handshake.tunnel_destination.size();
}

static Value OptionalText(const std::string &text) {
	return text.empty() ? Value(LogicalType::VARCHAR) : Value(text);
}

static Value OptionalList(bool present, const std::vector<std::string> &items) {
	return present ? TextList(items) : Value(LogicalType::LIST(LogicalType::VARCHAR));
}

static void SetTlsCertificates(Vector &vector, idx_t row,
                               const packetquapture::TlsList<packetquapture::TlsCertificate> &chain) {
	if (!chain.present) {
		FlatVector::SetNull(vector, row, true);
		return;
	}
	static const LogicalType type = TlsCertificateType();
	duckdb::vector<Value> values;
	for (const auto &certificate : chain.values) {
		if (!certificate.parsed) {
			values.push_back(Value(type));
			continue;
		}
		const auto &fields = certificate.fields;
		packetquapture::Ja4xParts ja4x;
		packetquapture::Ja4xStrings(fields, ja4x);
		values.push_back(Value::STRUCT(
		    type, {Value(fields.subject),
		           Value(fields.issuer),
		           Value(fields.serial),
		           Value::TIMESTAMP(timestamp_t(fields.not_before)),
		           Value::TIMESTAMP(timestamp_t(fields.not_after)),
		           TextList(fields.san_dns),
		           TextList(fields.san_ip),
		           Value(Ja4Hash12(ja4x.issuer) + "_" + Ja4Hash12(ja4x.subject) + "_" + Ja4Hash12(ja4x.extensions)),
		           Value(ja4x.issuer + "_" + ja4x.subject + "_" + ja4x.extensions),
		           OptionalText(fields.sha1),
		           OptionalText(fields.sha256),
		           OptionalText(fields.signature_algorithm),
		           OptionalText(fields.public_key_algorithm),
		           fields.public_key_bits != 0 ? Value::UINTEGER(fields.public_key_bits) : Value(LogicalType::UINTEGER),
		           OptionalText(fields.public_key_curve),
		           fields.has_basic_constraints ? Value::BOOLEAN(fields.is_ca) : Value(LogicalType::BOOLEAN),
		           fields.has_path_length ? Value::UINTEGER(fields.path_length) : Value(LogicalType::UINTEGER),
		           OptionalList(fields.has_key_usage, fields.key_usage),
		           OptionalList(fields.has_extended_key_usage, fields.extended_key_usage),
		           OptionalText(fields.subject_key_id),
		           OptionalText(fields.authority_key_id),
		           OptionalList(fields.has_authority_info_access, fields.ocsp_urls),
		           OptionalList(fields.has_authority_info_access, fields.ca_issuers_urls),
		           OptionalList(fields.has_crl_distribution_points, fields.crl_urls),
		           OptionalList(fields.has_policies, fields.policies)}));
	}
	vector.SetValue(row, Value::LIST(type, values));
}

// One row's fingerprint inputs, built on first use: the hash and raw columns of
// JA3, JA3S, JA4 and JA4S share them, so projecting both builds each once.
class TlsFingerprintInputs {
public:
	explicit TlsFingerprintInputs(const packetquapture::TlsHandshake &handshake_p) : handshake(handshake_p) {
	}
	// JA3 for the client side, JA3S for the server's; null when not computable.
	const std::string *Ja3(bool client) {
		auto &slot = ja3[client ? 0 : 1];
		if (!slot.built) {
			slot.built = true;
			slot.valid = client ? packetquapture::Ja3String(handshake, slot.text)
			                    : packetquapture::Ja3sString(handshake, slot.text);
		}
		return slot.valid ? &slot.text : nullptr;
	}
	// JA4 for the client side, JA4S for the server's; null when not computable.
	const packetquapture::Ja4Parts *Ja4(bool client) {
		auto &slot = ja4[client ? 0 : 1];
		if (!slot.built) {
			slot.built = true;
			slot.valid = client ? packetquapture::Ja4Strings(handshake, slot.parts)
			                    : packetquapture::Ja4sStrings(handshake, slot.parts);
		}
		return slot.valid ? &slot.parts : nullptr;
	}

private:
	struct Ja3Slot {
		bool built = false, valid = false;
		std::string text;
	};
	struct Ja4Slot {
		bool built = false, valid = false;
		packetquapture::Ja4Parts parts;
	};
	const packetquapture::TlsHandshake &handshake;
	Ja3Slot ja3[2];
	Ja4Slot ja4[2];
};

// The connection and provenance columns.
static void SetHandshakeKeyValue(Vector &vector, idx_t row, column_t column, const string &filename,
                                 const packetquapture::TlsHandshake &handshake) {
	PQ_ASSERT(column < TLS_HELLO_COLUMNS_BEGIN);
	const auto &key = handshake.key;
	if (column < CONNECTION_COLUMN_COUNT) {
		SetConnectionValue(vector, row, column, filename, key);
		return;
	}
	switch (column) {
	// A stream id is NULL when that direction of the connection was not captured.
	case 8:
		SetOptionalScalar(vector, row, handshake.has_client_stream, handshake.client_stream_id);
		break;
	case 9:
		SetOptionalScalar(vector, row, handshake.has_server_stream, handshake.server_stream_id);
		break;
	case 10:
		SetDecodedScalar(vector, row, handshake.handshake_number);
		break;
	case 11:
		SetDecodedScalar(vector, row, handshake.first.number);
		break;
	case 12:
		SetDecodedScalar(vector, row, handshake.last.number);
		break;
	default: {
		const auto &stamp = column == 13 ? handshake.first : handshake.last;
		SetOptionalScalar(vector, row, stamp.has_timestamp, timestamp_t(stamp.timestamp));
		break;
	}
	}
}

// What the hellos said, and the row's status.
static void SetHandshakeHelloValue(Vector &vector, idx_t row, column_t column,
                                   const packetquapture::TlsHandshake &handshake) {
	PQ_ASSERT(column >= TLS_HELLO_COLUMNS_BEGIN && column < TLS_LIST_COLUMNS_BEGIN);
	switch (column) {
	case 15:
		SetDecodedScalar(vector, row, handshake.has_client_hello);
		break;
	case 16:
		SetDecodedScalar(vector, row, handshake.has_server_hello);
		break;
	case 17:
		if (handshake.has_sni) {
			SetStringCell(vector, row, handshake.sni);
		} else {
			FlatVector::SetNull(vector, row, true);
		}
		break;
	case 18:
		SetOptionalScalar(vector, row, handshake.has_client_version, handshake.client_version);
		break;
	case 19:
		SetOptionalScalar(vector, row, handshake.has_negotiated_version, handshake.negotiated_version);
		break;
	case 20:
		SetOptionalScalar(vector, row, handshake.has_cipher_suite, handshake.cipher_suite);
		break;
	case 21:
		// Undecidable without both directions, and meaningless in TLS 1.3.
		SetOptionalScalar(vector, row, handshake.has_resumed, handshake.resumed);
		break;
	case 22:
		SetStringCell(vector, row, packetquapture::TlsStatusName(handshake.status));
		break;
	case 23:
		SetOptionalText(vector, row, handshake.error);
		break;
	default:
		SetScalarListCell(vector, row, handshake.key.vlans.data(), handshake.key.vlans.size());
		break;
	}
}

// The hello lists, each with its GREASE-free twin, and the warnings.
static void SetHandshakeListValue(Vector &vector, idx_t row, column_t column,
                                  const packetquapture::TlsHandshake &handshake) {
	PQ_ASSERT(column >= TLS_LIST_COLUMNS_BEGIN && column < TLS_FINGERPRINT_COLUMNS_BEGIN);
	switch (column) {
	case 25:
	case 26:
		SetTlsCodes(vector, row, handshake.client_cipher_suites, column == 26);
		break;
	case 27:
	case 28:
		SetTlsCodes(vector, row, handshake.client_extensions, column == 28);
		break;
	case 29:
	case 30:
		SetTlsCodes(vector, row, handshake.client_supported_groups, column == 30);
		break;
	case 31:
	case 32:
		SetTlsCodes(vector, row, handshake.client_signature_algorithms, column == 32);
		break;
	case 33:
	case 34:
		SetTlsCodes(vector, row, handshake.client_supported_versions, column == 34);
		break;
	case 35: {
		// Point formats have no GREASE values, so there is no filtered twin.
		const auto &list = handshake.client_ec_point_formats;
		if (!list.present) {
			FlatVector::SetNull(vector, row, true);
			break;
		}
		SetScalarListCell(vector, row, list.values.data(), list.values.size());
		break;
	}
	case 36:
	case 37:
		SetTlsAlpn(vector, row, handshake.client_alpn, column == 37);
		break;
	case 38:
	case 39:
		SetTlsCodes(vector, row, handshake.server_extensions, column == 39);
		break;
	case 40:
		if (handshake.server_alpn.present && !handshake.server_alpn.values.empty()) {
			SetStringCell(vector, row, packetquapture::EscapeTlsText(handshake.server_alpn.values.front()));
		} else {
			FlatVector::SetNull(vector, row, true);
		}
		break;
	default:
		SetStringListCell(
		    vector, row, handshake.warnings, [](const std::string &) { return true; },
		    [](const std::string &warning) { return warning; });
		break;
	}
}

// JA3 and JA3S, then JA4 and JA4S, each hashed and raw. Fingerprints are built
// only when projected, like every other column, so queries that do not ask for
// them pay nothing. NULL rather than a hash of partial input; see
// tls_fingerprint.hpp. JA4S is FoxIO License 1.1; see NOTICE.
static void SetHandshakeFingerprintValue(Vector &vector, idx_t row, column_t column,
                                         TlsFingerprintInputs &fingerprints) {
	PQ_ASSERT(column >= TLS_FINGERPRINT_COLUMNS_BEGIN && column < TLS_FINGERPRINT_COLUMNS_END);
	if (column < 46) {
		const auto *text = fingerprints.Ja3(column == 42 || column == 43);
		if (text == nullptr) {
			FlatVector::SetNull(vector, row, true);
		} else if (column == 43 || column == 45) {
			SetStringCell(vector, row, *text);
		} else {
			MD5Context md5;
			md5.Add(*text);
			SetStringCell(vector, row, md5.FinishHex());
		}
		return;
	}
	const bool client = column == 46 || column == 47;
	const auto *parts = fingerprints.Ja4(client);
	if (parts == nullptr) {
		FlatVector::SetNull(vector, row, true);
	} else if (column == 47 || column == 49) {
		SetStringCell(vector, row, parts->prefix + "_" + parts->first + "_" + parts->second);
	} else {
		// JA4S carries its one cipher suite as is; JA4 hashes its cipher list.
		const auto first = client ? Ja4Hash12(parts->first) : parts->first;
		SetStringCell(vector, row, parts->prefix + "_" + first + "_" + Ja4Hash12(parts->second));
	}
}

// NULL unless a prefix came before TLS in a captured direction. The protocol
// is the client's reading of its own prefix when it has one, since only the
// client's request names the destination; otherwise the server's.
static void SetHandshakeTunnel(Vector &vector, idx_t row, const packetquapture::TlsHandshake &handshake) {
	if (handshake.client_prefix_bytes == 0 && handshake.server_prefix_bytes == 0) {
		FlatVector::SetNull(vector, row, true);
		return;
	}
	const auto &protocol = !handshake.client_tunnel.empty() ? handshake.client_tunnel : handshake.server_tunnel;
	vector.SetValue(
	    row, Value::STRUCT(TlsTunnelType(), {protocol.empty() ? Value(LogicalType::VARCHAR) : Value(protocol),
	                                         handshake.tunnel_destination.empty() ? Value(LogicalType::VARCHAR)
	                                                                              : Value(handshake.tunnel_destination),
	                                         handshake.has_client_hello ? Value::UINTEGER(handshake.client_prefix_bytes)
	                                                                    : Value(LogicalType::UINTEGER),
	                                         handshake.has_server_hello ? Value::UINTEGER(handshake.server_prefix_bytes)
	                                                                    : Value(LogicalType::UINTEGER)}));
}

static void SetHandshakeValue(Vector &vector, idx_t row, column_t column, const string &filename,
                              const packetquapture::TlsHandshake &handshake, TlsFingerprintInputs &fingerprints) {
	if (column < TLS_HELLO_COLUMNS_BEGIN) {
		SetHandshakeKeyValue(vector, row, column, filename, handshake);
	} else if (column < TLS_LIST_COLUMNS_BEGIN) {
		SetHandshakeHelloValue(vector, row, column, handshake);
	} else if (column < TLS_FINGERPRINT_COLUMNS_BEGIN) {
		SetHandshakeListValue(vector, row, column, handshake);
	} else if (column < TLS_FINGERPRINT_COLUMNS_END) {
		SetHandshakeFingerprintValue(vector, row, column, fingerprints);
	} else if (column == TLS_SERVER_CERTIFICATES) {
		// The chain from each side's Certificate message, leaf first. An entry that
		// did not parse is a NULL element, so positions still match the chain.
		SetTlsCertificates(vector, row, handshake.server_certificates);
	} else if (column == TLS_CLIENT_CERTIFICATES) {
		SetTlsCertificates(vector, row, handshake.client_certificates);
	} else if (column == TLS_TUNNEL) {
		SetHandshakeTunnel(vector, row, handshake);
	} else {
		throw InternalException("Unexpected read_tls column id %d", column);
	}
}

// Hashing certificates costs per certificate, so the assembler does it only when
// a certificate column is projected. Decided on the worker's first call.
static void ConfigureTlsWorker(const StreamGlobalState &global, StreamScanState &state) {
	if (state.tls_configured) {
		return;
	}
	for (const auto column : global.columns) {
		state.tls_digest = state.tls_digest || column == TLS_SERVER_CERTIFICATES || column == TLS_CLIENT_CERTIFICATES;
	}
	state.tls_assembler = NewTlsAssembler(state.tls_digest);
	state.tls_configured = true;
}

// Writes the next held handshake as output row `row`; returns its estimated bytes.
static idx_t EmitTlsRow(const PcapBindData &bind, const StreamGlobalState &global, StreamScanState &state,
                        DataChunk &output, idx_t row) {
	PQ_ASSERT(state.tls_pending_index < state.tls_pending.size());
	const auto &handshake = state.tls_pending[state.tls_pending_index++];
	TlsFingerprintInputs fingerprints(handshake);
	for (idx_t i = 0; i < global.columns.size(); ++i) {
		if (!bind.SetPartition(output.data[i], row, global.columns[i], state.tls_pending_file_index)) {
			SetHandshakeValue(output.data[i], row, global.columns[i], state.tls_pending_filename, handshake,
			                  fingerprints);
		}
	}
	return TlsRowBytes(state.tls_pending_filename, handshake);
}

static void TlsScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &bind = input.bind_data->Cast<PcapBindData>();
	auto &global = input.global_state->Cast<StreamGlobalState>();
	auto &state = input.local_state->Cast<StreamScanState>();
	if (!AdmitStreamWorker(global, state)) {
		return;
	}
	idx_t count = 0, output_bytes = 0;
	ConfigureTlsWorker(global, state);
	while (count < STANDARD_VECTOR_SIZE && output_bytes < STREAM_OUTPUT_BATCH_BYTES) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		if (state.tls_pending_index < state.tls_pending.size()) {
			output_bytes += EmitTlsRow(bind, global, state, output, count);
			++count;
			continue;
		}
		state.tls_pending.clear();
		state.tls_pending_index = 0;
		if (state.tls_drained) {
			break;
		}
		auto &event = state.event;
		if (!NextStreamEvent(context, bind, global, state, event)) {
			// Directions still waiting for a peer are reported on their own.
			state.tls_drained = true;
			state.tls_pending = state.tls_assembler.Finish();
			state.tls_pending_filename = state.tls_open_filename;
			state.tls_pending_file_index = state.tls_open_file_index;
			continue;
		}
		// TLS runs over TCP, and a TLS scan reassembles TCP only (the reader drops
		// every other packet), so a non-TCP event would mean that filter broke.
		PQ_ASSERT(event.tcp);
		if (state.tls_open_filename != state.filename || state.tls_open_file_index != state.file_index) {
			// A connection cannot span files, so anything still held belongs to
			// the file just finished and is reported before moving on.
			state.tls_pending = state.tls_assembler.Finish();
			state.tls_pending_filename = state.tls_open_filename;
			state.tls_pending_file_index = state.tls_open_file_index;
			state.tls_open_filename = state.filename;
			state.tls_open_file_index = state.file_index;
		}
		auto handshakes = state.tls_assembler.Add(event.stream);
		if (!handshakes.empty()) {
			// Nothing pairs on the first stream of a file, so rows held from the
			// previous file are never pending here; were they, these rows would be
			// filed under that file's name.
			PQ_ASSERT(state.tls_pending.empty());
			state.tls_pending_filename = state.filename;
			state.tls_pending_file_index = state.file_index;
			state.tls_pending = std::move(handshakes);
		}
	}
	output.SetCardinality(count);
	if (!count) {
		ReleaseStreamWorker(bind, state);
	}
}

} // namespace

void RegisterTlsReader(ExtensionLoader &loader) {
	TableFunction tls("read_tls", {LogicalType::VARCHAR}, TlsScan, BindCapture<TlsBind>, TlsInit, StreamInitLocal);
	tls.projection_pushdown = true;
	tls.table_scan_progress = CaptureScanProgress;
	// File-level pruning only: a segment-level predicate could remove bytes needed
	// to reconstruct a handshake that would have matched it.
	tls.pushdown_complex_filter = PruneCaptureFiles;
	AddCaptureOptions(tls);
	tls.named_parameters["tcp_idle_timeout"] = LogicalType::INTERVAL;
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(tls));
}

} // namespace duckdb
