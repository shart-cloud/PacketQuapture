#pragma once

#include "capture_reader.hpp"
#include "dns_decoder.hpp"
#include "packet_decoder.hpp"
#include "pq_assert.hpp"
#include "tls_record.hpp"

#include "duckdb/common/types/value.hpp"
#include "duckdb/common/types/vector.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace duckdb {

// Cells are written straight into the flat output vectors. Building a Value per
// cell boxed every scalar and heap-allocated every string, which profiled at about
// a sixth of a read_packets scan.
template <class T>
inline void SetDecodedScalar(Vector &vector, idx_t row, T value) {
	PQ_ASSERT(vector.GetType().InternalType() == GetTypeId<T>());
	FlatVector::SetNull(vector, row, false);
	FlatVector::GetData<T>(vector)[row] = value;
}

template <class T>
inline void SetOptionalScalar(Vector &vector, idx_t row, bool present, T value) {
	if (present) {
		SetDecodedScalar(vector, row, value);
	} else {
		FlatVector::SetNull(vector, row, true);
	}
}

void SetStringCell(Vector &vector, idx_t row, const char *data, idx_t length);
void SetStringCell(Vector &vector, idx_t row, const string &text);
void SetOptionalText(Vector &vector, idx_t row, const string &text);
void SetMacCell(Vector &vector, idx_t row, const std::array<uint8_t, 6> &address);
void SetIpCell(Vector &vector, idx_t row, const std::array<uint8_t, 16> &address, uint8_t version);

struct KeepAll {
	template <class T>
	bool operator()(const T &) const {
		return true;
	}
};

// A LIST cell of fixed-width values, appended to the list vector's child. Only
// values keep accepts are written, which drops GREASE from the filtered lists.
template <class T, class KEEP = KeepAll>
inline void SetScalarListCell(Vector &vector, idx_t row, const T *values, idx_t count, KEEP keep = KEEP()) {
	PQ_ASSERT(vector.GetType().InternalType() == PhysicalType::LIST);
	const auto offset = ListVector::GetListSize(vector);
	ListVector::Reserve(vector, offset + count);
	auto &child = ListVector::GetEntry(vector);
	PQ_ASSERT(child.GetType().InternalType() == GetTypeId<T>());
	auto *data = FlatVector::GetData<T>(child);
	auto &validity = FlatVector::Validity(child);
	idx_t kept = 0;
	for (idx_t i = 0; i < count; ++i) {
		if (keep(values[i])) {
			validity.SetValid(offset + kept);
			data[offset + kept++] = values[i];
		}
	}
	PQ_ASSERT(kept <= count);
	ListVector::SetListSize(vector, offset + kept);
	FlatVector::SetNull(vector, row, false);
	FlatVector::GetData<list_entry_t>(vector)[row] = list_entry_t(offset, kept);
}

// A LIST(VARCHAR) cell; render turns each kept item into its valid UTF-8 text.
template <class ITEM, class KEEP, class RENDER>
inline void SetStringListCell(Vector &vector, idx_t row, const std::vector<ITEM> &items, KEEP keep, RENDER render) {
	PQ_ASSERT(vector.GetType().InternalType() == PhysicalType::LIST);
	const auto offset = ListVector::GetListSize(vector);
	ListVector::Reserve(vector, offset + items.size());
	auto &child = ListVector::GetEntry(vector);
	PQ_ASSERT(child.GetType().InternalType() == PhysicalType::VARCHAR);
	auto *data = FlatVector::GetData<string_t>(child);
	auto &validity = FlatVector::Validity(child);
	idx_t kept = 0;
	for (const auto &item : items) {
		if (keep(item)) {
			const string text = render(item);
			validity.SetValid(offset + kept);
			data[offset + kept++] = StringVector::AddString(child, text);
		}
	}
	ListVector::SetListSize(vector, offset + kept);
	FlatVector::SetNull(vector, row, false);
	FlatVector::GetData<list_entry_t>(vector)[row] = list_entry_t(offset, kept);
}

const LogicalType &DnsQuestionType();
const LogicalType &DnsRecordType();
Value DnsRecordsValue(const std::vector<packetquapture::DnsRecord> &records);
void AppendDnsColumns(vector<LogicalType> &types, vector<string> &names);

void SetOutputValue(Vector &vector, idx_t row, column_t column_id, const PacketRecord &record);
void SetDecodedValue(Vector &vector, idx_t row, column_t column, const packetquapture::DecodedPacket &packet);
void SetTlsValue(Vector &vector, idx_t row, column_t slot, const packetquapture::TlsRecord &tls);
void SetDnsValue(Vector &vector, idx_t row, column_t dns_column, const packetquapture::DnsMessage &dns);
void SetRecordValue(Vector &vector, idx_t row, column_t column, const PacketRecord &record);

} // namespace duckdb
