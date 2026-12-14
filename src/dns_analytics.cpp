#include "dns_analytics.hpp"
#include "pq_assert.hpp"
#include "dns_analytics_resources.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/vector.hpp"
#include "duckdb/common/vector_operations/unary_executor.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/parsed_data/create_macro_info.hpp"
#include "duckdb/parser/statement/create_statement.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <sstream>
#include <unordered_set>

namespace duckdb {
namespace {

struct PslSection {
	unordered_set<string> exact;
	unordered_set<string> wildcard;
	unordered_set<string> exception;
};

struct PslData {
	PslSection icann;
	PslSection private_domains;
};

struct PslResult {
	string public_suffix;
	string registrable_domain;
	string left_payload;
	string section = "unknown";
	string rule = "*";
};

static string LowerAscii(string value) {
	for (auto &character : value) {
		character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
	}
	return value;
}

static const PslData &GetPslData() {
	static const PslData data = [] {
		PslData result;
		PslSection *section = &result.icann;
		std::istringstream input(PUBLIC_SUFFIX_LIST);
		string line;
		while (std::getline(input, line)) {
			if (!line.empty() && line.back() == '\r') {
				line.pop_back();
			}
			if (line == "// ===BEGIN PRIVATE DOMAINS===") {
				section = &result.private_domains;
				continue;
			}
			if (line.empty() || line.rfind("//", 0) == 0) {
				continue;
			}
			line = LowerAscii(line);
			if (line[0] == '!') {
				section->exception.insert(line.substr(1));
			} else if (line.rfind("*.", 0) == 0) {
				section->wildcard.insert(line.substr(2));
			} else {
				section->exact.insert(std::move(line));
			}
		}
		return result;
	}();
	return data;
}

static bool NormalizeName(const char *data, idx_t size, string &name, vector<idx_t> &starts) {
	while (size > 0 && data[size - 1] == '.') {
		--size;
	}
	if (size == 0) {
		return false;
	}
	name.resize(size);
	for (idx_t i = 0; i < size; ++i) {
		name[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(data[i])));
	}
	idx_t begin = 0;
	while (begin <= name.size()) {
		auto end = name.find('.', begin);
		if (end == string::npos) {
			end = name.size();
		}
		if (end == begin) {
			return false;
		}
		starts.push_back(begin);
		if (end == name.size()) {
			break;
		}
		begin = end + 1;
	}
	return true;
}

// Derives the public suffix, registrable domain and left payload once the
// number of public labels is known; leaves them empty when that count is unusable.
static void FillPslNames(const string &name, const vector<idx_t> &starts, idx_t public_label_count, PslResult &result) {
	const auto label_count = starts.size();
	if (public_label_count == 0 || public_label_count > label_count) {
		return;
	}
	result.public_suffix.assign(name, starts[label_count - public_label_count], string::npos);
	if (label_count > public_label_count) {
		const auto registrable_begin = label_count - public_label_count - 1;
		result.registrable_domain.assign(name, starts[registrable_begin], string::npos);
		if (registrable_begin > 0) {
			const auto payload_end = starts[registrable_begin] - 1;
			PQ_ASSERT(name[payload_end] == '.');
			result.left_payload.reserve(payload_end);
			for (idx_t i = 0; i < payload_end; ++i) {
				if (name[i] != '.') {
					result.left_payload.push_back(name[i]);
				}
			}
		}
	}
}

static PslResult ResolvePsl(const char *input_data, idx_t input_size) {
	string name;
	vector<idx_t> starts;
	PslResult result;
	if (!NormalizeName(input_data, input_size, name, starts)) {
		return result;
	}
	const auto &data = GetPslData();
	const auto label_count = starts.size();
	// Labels are non-empty, so the name from label i on is a suffix of the normalized
	// name. One buffer is refilled per candidate instead of allocating a label vector.
	string candidate;
	candidate.reserve(name.size());
	auto suffix = [&](idx_t i) -> const string & {
		candidate.assign(name, starts[i], string::npos);
		return candidate;
	};
	idx_t public_label_count = 1;
	bool exception_match = false;
	for (idx_t i = 0; i < label_count; ++i) {
		suffix(i);
		for (const auto *section : {&data.icann, &data.private_domains}) {
			if (section->exception.find(candidate) != section->exception.end()) {
				public_label_count = label_count - i - 1;
				result.section = section == &data.icann ? "icann" : "private";
				result.rule = "!" + candidate;
				exception_match = true;
				break;
			}
		}
		if (exception_match) {
			break;
		}
	}
	if (!exception_match) {
		for (idx_t i = 0; i < label_count; ++i) {
			suffix(i);
			const auto candidate_count = label_count - i;
			for (const auto *section : {&data.icann, &data.private_domains}) {
				if (section->exact.find(candidate) != section->exact.end() &&
				    (candidate_count > public_label_count || result.section == "unknown")) {
					public_label_count = candidate_count;
					result.section = section == &data.icann ? "icann" : "private";
					result.rule = candidate;
				}
				if (i > 0 && section->wildcard.find(candidate) != section->wildcard.end() &&
				    candidate_count + 1 > public_label_count) {
					public_label_count = candidate_count + 1;
					result.section = section == &data.icann ? "icann" : "private";
					result.rule = "*." + candidate;
				}
			}
		}
	}
	FillPslNames(name, starts, public_label_count, result);
	return result;
}

static LogicalType PslResultType() {
	child_list_t<LogicalType> children;
	children.emplace_back("public_suffix", LogicalType::VARCHAR);
	children.emplace_back("registrable_domain", LogicalType::VARCHAR);
	children.emplace_back("left_payload", LogicalType::VARCHAR);
	children.emplace_back("section", LogicalType::VARCHAR);
	children.emplace_back("rule", LogicalType::VARCHAR);
	return LogicalType::STRUCT(std::move(children));
}

static void WritePslConstant(vector<unique_ptr<Vector>> &entries, const PslResult &resolved) {
	const auto &r = resolved;
	const string *fields[] = {&r.public_suffix, &r.registrable_domain, &r.left_payload, &r.section, &r.rule};
	PQ_ASSERT(entries.size() == 5);
	for (idx_t col = 0; col < 5; ++col) {
		auto &child = *entries[col];
		ConstantVector::SetNull(child, false);
		ConstantVector::GetData<string_t>(child)[0] = StringVector::AddString(child, *fields[col]);
	}
}

static void WritePslFlatRow(vector<unique_ptr<Vector>> &entries, idx_t row, const PslResult &resolved) {
	const auto &r = resolved;
	const string *fields[] = {&r.public_suffix, &r.registrable_domain, &r.left_payload, &r.section, &r.rule};
	PQ_ASSERT(entries.size() == 5);
	for (idx_t col = 0; col < 5; ++col) {
		auto &child = *entries[col];
		FlatVector::SetNull(child, row, false);
		FlatVector::GetData<string_t>(child)[row] = StringVector::AddString(child, *fields[col]);
	}
}

static void PslStructFunction(DataChunk &args, ExpressionState &, Vector &result) {
	auto &input = args.data[0];
	auto &entries = StructVector::GetEntries(result);
	PQ_ASSERT(entries.size() == 5);
	if (input.GetVectorType() == VectorType::CONSTANT_VECTOR) {
		result.SetVectorType(VectorType::CONSTANT_VECTOR);
		for (auto &child : entries) {
			child->SetVectorType(VectorType::CONSTANT_VECTOR);
		}
		if (ConstantVector::IsNull(input)) {
			ConstantVector::SetNull(result, true);
			for (auto &child : entries) {
				ConstantVector::SetNull(*child, true);
			}
			return;
		}
		ConstantVector::SetNull(result, false);
		const auto value = ConstantVector::GetData<string_t>(input)[0];
		WritePslConstant(entries, ResolvePsl(value.GetData(), value.GetSize()));
		return;
	}
	const auto count = args.size();
	UnifiedVectorFormat unified;
	input.ToUnifiedFormat(count, unified);
	const auto *inputs = UnifiedVectorFormat::GetData<string_t>(unified);
	result.SetVectorType(VectorType::FLAT_VECTOR);
	for (auto &child : entries) {
		child->SetVectorType(VectorType::FLAT_VECTOR);
	}
	bool has_previous = false;
	string_t previous_input;
	PslResult cached;
	for (idx_t row = 0; row < count; ++row) {
		const auto idx = unified.sel->get_index(row);
		if (!unified.validity.RowIsValid(idx)) {
			FlatVector::SetNull(result, row, true);
			for (auto &child : entries) {
				FlatVector::SetNull(*child, row, true);
			}
			continue;
		}
		FlatVector::SetNull(result, row, false);
		const auto current = inputs[idx];
		if (!has_previous || !(current == previous_input)) {
			cached = ResolvePsl(current.GetData(), current.GetSize());
			previous_input = current;
			has_previous = true;
		}
		WritePslFlatRow(entries, row, cached);
	}
}

template <string PslResult::*MEMBER>
static void PslStringFunction(DataChunk &args, ExpressionState &, Vector &result) {
	UnaryExecutor::Execute<string_t, string_t>(args.data[0], result, args.size(), [&](string_t input) {
		const auto resolved = ResolvePsl(input.GetData(), input.GetSize());
		return StringVector::AddString(result, resolved.*MEMBER);
	});
}

static void NormalizedEntropy(DataChunk &args, ExpressionState &, Vector &result) {
	UnaryExecutor::Execute<string_t, double>(args.data[0], result, args.size(), [&](string_t input) {
		const auto *data = input.GetData();
		const auto size = input.GetSize();
		if (size == 0) {
			return 0.0;
		}
		std::array<idx_t, 256> counts {};
		for (idx_t i = 0; i < size; ++i) {
			counts[static_cast<unsigned char>(data[i])]++;
		}
		double entropy = 0;
		for (const auto count : counts) {
			if (count == 0) {
				continue;
			}
			const auto probability = static_cast<double>(count) / static_cast<double>(size);
			entropy -= probability * std::log2(probability);
		}
		// Six bits per byte is the entropy of a uniform 64-symbol alphabet, as in
		// base64, the densest encoding a DNS label commonly carries; anything at or
		// above it scores 1 (TRAFFIC_ANALYTICS.md).
		return std::min(1.0, entropy / 6.0);
	});
}

static void EncodedRatio(DataChunk &args, ExpressionState &, Vector &result) {
	UnaryExecutor::Execute<string_t, double>(args.data[0], result, args.size(), [&](string_t input) {
		const auto *data = input.GetData();
		const auto size = input.GetSize();
		if (size == 0) {
			return 0.0;
		}
		idx_t hexadecimal = 0;
		idx_t base32 = 0;
		for (idx_t i = 0; i < size; ++i) {
			const auto character = static_cast<char>(std::tolower(static_cast<unsigned char>(data[i])));
			if ((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
				hexadecimal++;
			}
			if ((character >= 'a' && character <= 'z') || (character >= '2' && character <= '7')) {
				base32++;
			}
		}
		const auto denominator = static_cast<double>(size);
		return std::max(hexadecimal / denominator, base32 / denominator);
	});
}

static void RegisterMacros(ExtensionLoader &loader) {
	Parser parser;
	parser.ParseQuery(DNS_ANALYTICS_SQL);
	for (auto &statement : parser.statements) {
		if (statement->type != StatementType::CREATE_STATEMENT) {
			throw InternalException("DNS analytics SQL contains a non-CREATE statement");
		}
		auto &create = statement->Cast<CreateStatement>();
		if (create.info->type != CatalogType::TABLE_MACRO_ENTRY) {
			throw InternalException("DNS analytics SQL contains a non-table-macro definition");
		}
		auto &macro = create.info->Cast<CreateMacroInfo>();
		macro.catalog = SYSTEM_CATALOG;
		macro.schema = DEFAULT_SCHEMA;
		macro.internal = true;
		macro.on_conflict = OnCreateConflict::ALTER_ON_CONFLICT;
		loader.RegisterFunction(macro);
	}
}

} // namespace

void RegisterDnsAnalytics(ExtensionLoader &loader) {
	loader.RegisterFunction(ScalarFunction("packetquapture_dns_resolve_suffix", {LogicalType::VARCHAR}, PslResultType(),
	                                       PslStructFunction));
	loader.RegisterFunction(ScalarFunction("packetquapture_dns_public_suffix", {LogicalType::VARCHAR},
	                                       LogicalType::VARCHAR, PslStringFunction<&PslResult::public_suffix>));
	loader.RegisterFunction(ScalarFunction("packetquapture_dns_registrable_domain", {LogicalType::VARCHAR},
	                                       LogicalType::VARCHAR, PslStringFunction<&PslResult::registrable_domain>));
	loader.RegisterFunction(ScalarFunction("packetquapture_dns_left_payload", {LogicalType::VARCHAR},
	                                       LogicalType::VARCHAR, PslStringFunction<&PslResult::left_payload>));
	loader.RegisterFunction(ScalarFunction("packetquapture_dns_suffix_section", {LogicalType::VARCHAR},
	                                       LogicalType::VARCHAR, PslStringFunction<&PslResult::section>));
	loader.RegisterFunction(ScalarFunction("packetquapture_dns_suffix_rule", {LogicalType::VARCHAR},
	                                       LogicalType::VARCHAR, PslStringFunction<&PslResult::rule>));
	loader.RegisterFunction(ScalarFunction("packetquapture_dns_normalized_entropy", {LogicalType::VARCHAR},
	                                       LogicalType::DOUBLE, NormalizedEntropy));
	loader.RegisterFunction(
	    ScalarFunction("packetquapture_dns_encoded_ratio", {LogicalType::VARCHAR}, LogicalType::DOUBLE, EncodedRatio));
	RegisterMacros(loader);
}

} // namespace duckdb
