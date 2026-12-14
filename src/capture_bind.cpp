#include "capture_bind.hpp"
#include "inventory_reader.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/hive_partitioning.hpp"
#include "duckdb/common/multi_file/multi_file_reader.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/interval.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"

#include <functional>
#include <limits>
#include <map>

namespace duckdb {

unique_ptr<FunctionData> PcapBindData::Copy() const {
	auto result = make_uniq<PcapBindData>();
	result->files = files;
	result->types = types;
	result->column_stages = column_stages;
	result->selected_indices = selected_indices;
	result->base_column_count = base_column_count;
	result->hive_partitioning = hive_partitioning;
	result->partition_keys = partition_keys;
	result->partition_values = partition_values;
	result->catalog = catalog;
	result->catalog_immutable = catalog_immutable;
	result->dns_scan = dns_scan;
	result->stream_plan = stream_plan;
	result->flow_plan = flow_plan;
	result->flow_limits = flow_limits;
	result->flow_scan = flow_scan;
	result->stream_limits = stream_limits;
	result->stream_scan = stream_scan;
	result->compression = compression;
	if (flow_plan) {
		flow_plan->scans.fetch_add(1);
	}
	if (stream_plan) {
		stream_plan->scans.fetch_add(1);
	}
	return std::move(result);
}

bool PcapBindData::Equals(const FunctionData &other_p) const {
	auto &other = other_p.Cast<PcapBindData>();
	if (catalog != other.catalog || catalog_immutable != other.catalog_immutable || flow_scan != other.flow_scan ||
	    flow_limits.tcp_idle_us != other.flow_limits.tcp_idle_us ||
	    flow_limits.udp_idle_us != other.flow_limits.udp_idle_us ||
	    flow_limits.max_flows != other.flow_limits.max_flows || stream_scan != other.stream_scan ||
	    stream_limits.tcp_idle_us != other.stream_limits.tcp_idle_us || compression != other.compression ||
	    files.size() != other.files.size() || types != other.types || column_stages != other.column_stages ||
	    dns_scan != other.dns_scan || selected_indices != other.selected_indices ||
	    base_column_count != other.base_column_count || hive_partitioning != other.hive_partitioning ||
	    partition_keys != other.partition_keys || partition_values.size() != other.partition_values.size()) {
		return false;
	}
	for (idx_t i = 0; i < files.size(); i++) {
		if (files[i].path != other.files[i].path) {
			return false;
		}
	}
	for (idx_t file = 0; file < partition_values.size(); ++file) {
		for (idx_t key = 0; key < partition_keys.size(); ++key) {
			if (!Value::NotDistinctFrom(partition_values[file][key], other.partition_values[file][key])) {
				return false;
			}
		}
	}
	return true;
}

static idx_t NamedColumn(const vector<string> &names, const char *name) {
	for (idx_t i = 0; i < names.size(); ++i) {
		if (names[i] == name) {
			return i;
		}
	}
	throw InternalException("capture bind has no column named %s", name);
}

unique_ptr<FunctionData> PcapBind(ClientContext &context, TableFunctionBindInput &input,
                                  vector<LogicalType> &return_types, vector<string> &names) {
	auto result = make_uniq<PcapBindData>();
	auto multi_file_reader = MultiFileReader::Create(input.table_function);
	result->files = multi_file_reader->CreateFileList(context, input.inputs[0])->GetAllFiles();

	names = {"filename",     "packet_number", "timestamp",      "captured_length", "original_length", "link_type",
	         "interface_id", "packet_offset", "capture_format", "packet_data",     "section_number"};
	return_types = {LogicalType::VARCHAR,  LogicalType::UBIGINT,  LogicalType::TIMESTAMP, LogicalType::UINTEGER,
	                LogicalType::UINTEGER, LogicalType::UINTEGER, LogicalType::UINTEGER,  LogicalType::UBIGINT,
	                LogicalType::VARCHAR,  LogicalType::BLOB,     LogicalType::UINTEGER};
	// Every capture reader starts with these columns, and catalog pruning finds
	// the timestamp by position.
	PQ_ASSERT(names[PCAP_TIMESTAMP_COLUMN] == "timestamp");
	result->types = return_types;
	result->AppendStages(STAGE_PACKET, return_types.size());
	result->column_stages[NamedColumn(names, "packet_data")] = STAGE_PACKET_DATA;
	return std::move(result);
}

int64_t IdleTimeoutMicros(const Value &value, const char *what) {
	if (value.IsNull()) {
		throw BinderException("%s idle timeout must not be NULL", what);
	}
	const auto interval = value.GetValue<interval_t>();
	int64_t micros;
	if (interval.months || !Interval::TryGetMicro(interval, micros) || micros < 0) {
		throw BinderException("%s idle timeout must be a nonnegative fixed interval without months", what);
	}
	return micros;
}

// The stream readers share one transport core; tcp_idle_timeout is its only exposed limit.
void BindStreamOptions(FunctionData &result, const TableFunctionBindInput &input) {
	auto &bind = result.Cast<PcapBindData>();
	bind.stream_scan = true;
	for (auto &entry : input.named_parameters) {
		if (StringUtil::CIEquals(entry.first, "tcp_idle_timeout")) {
			bind.stream_limits.tcp_idle_us = IdleTimeoutMicros(entry.second, "TCP");
		}
	}
}

FileCompressionType ParseCompressionOption(const Value &value) {
	if (value.IsNull()) {
		throw BinderException("compression must not be NULL");
	}
	const auto mode = StringUtil::Lower(value.GetValue<string>());
	if (mode == "auto" || mode == "infer") {
		return FileCompressionType::AUTO_DETECT;
	}
	if (mode == "gzip") {
		return FileCompressionType::GZIP;
	}
	if (mode == "zstd") {
		return FileCompressionType::ZSTD;
	}
	if (mode == "none" || mode == "uncompressed") {
		return FileCompressionType::UNCOMPRESSED;
	}
	throw BinderException("compression must be auto, gzip, zstd, or none");
}

// Parses the capture options DuckDB passed, other than the ones the bind itself
// owns, into bind and options. Returns whether any Hive type option was given.
static bool BindCaptureOptions(ClientContext &context, TableFunctionBindInput &input, PcapBindData &bind,
                               MultiFileOptions &options) {
	auto reader = MultiFileReader::Create(input.table_function);
	bool has_type_options = false;
	for (auto &entry : input.named_parameters) {
		if (StringUtil::CIEquals(entry.first, "compression")) {
			bind.compression = ParseCompressionOption(entry.second);
			continue;
		}
		if (StringUtil::CIEquals(entry.first, "catalog")) {
			if (entry.second.IsNull()) {
				throw BinderException("catalog must not be NULL");
			}
			bind.catalog = BindInventoryCatalog(context, entry.second.GetValue<string>());
			continue;
		}
		if (StringUtil::CIEquals(entry.first, "catalog_validation")) {
			if (entry.second.IsNull()) {
				throw BinderException("catalog_validation must not be NULL");
			}
			auto mode = StringUtil::Lower(entry.second.GetValue<string>());
			if (mode != "strict" && mode != "immutable") {
				throw BinderException("catalog_validation must be strict or immutable");
			}
			bind.catalog_immutable = mode == "immutable";
			continue;
		}
		if (bind.flow_scan && (StringUtil::CIEquals(entry.first, "tcp_idle_timeout") ||
		                       StringUtil::CIEquals(entry.first, "udp_idle_timeout") ||
		                       StringUtil::CIEquals(entry.first, "max_active_flows"))) {
			continue;
		}
		if (bind.stream_scan && StringUtil::CIEquals(entry.first, "tcp_idle_timeout")) {
			continue;
		}
		if (!reader->ParseOption(entry.first, entry.second, options, context)) {
			throw BinderException("Unsupported capture option: %s", entry.first);
		}
		has_type_options |= !StringUtil::CIEquals(entry.first, "hive_partitioning");
	}
	return has_type_options;
}

// Adds a column per Hive partition key, typed and valued per file. Every path
// must carry the same keys.
static void BindHivePartitions(ClientContext &context, PcapBindData &bind, MultiFileOptions &options,
                               vector<LogicalType> &types, vector<string> &names) {
	PQ_ASSERT(!bind.files.empty());
	const auto partitions = HivePartitioning::Parse(bind.files[0].path);
	case_insensitive_set_t used_names;
	for (auto &name : names) {
		used_names.insert(name);
	}
	for (auto &entry : partitions) {
		if (!used_names.insert(entry.first).second) {
			throw BinderException("Capture partition column '%s' collides with an existing column", entry.first);
		}
		bind.partition_keys.push_back(entry.first);
	}
	for (auto &entry : options.hive_types_schema) {
		bool found = false;
		for (auto &key : bind.partition_keys) {
			found |= StringUtil::CIEquals(entry.first, key);
		}
		if (!found) {
			throw BinderException("Unknown capture partition in hive_types: %s", entry.first);
		}
	}
	// Validate all path metadata, including files that may later be pruned. No opens.
	// Each path is parsed once; the typing pass below reuses the result.
	vector<std::map<string, string>> parsed;
	parsed.reserve(bind.files.size());
	for (auto &file : bind.files) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		parsed.push_back(HivePartitioning::Parse(file.path));
		const auto &values = parsed.back();
		if (values.size() != partitions.size()) {
			throw BinderException("Hive partition mismatch between capture files '%s' and '%s'", bind.files[0].path,
			                      file.path);
		}
		for (auto &key : bind.partition_keys) {
			if (values.find(key) == values.end()) {
				throw BinderException("Hive partition mismatch in capture '%s': key '%s' not found", file.path, key);
			}
		}
	}
	if (options.hive_types_autocast) {
		SimpleMultiFileList files(bind.files);
		options.AutoDetectHiveTypesInternal(files, context);
	}
	for (auto &key : bind.partition_keys) {
		names.push_back(key);
		types.push_back(options.GetHiveLogicalType(key));
	}
	PQ_ASSERT(parsed.size() == bind.files.size());
	for (const auto &values : parsed) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		vector<Value> typed_values;
		for (auto &key : bind.partition_keys) {
			typed_values.push_back(options.GetHivePartitionValue(values.at(key), key, context));
		}
		bind.partition_values.push_back(std::move(typed_values));
	}
	bind.types = types;
}


unique_ptr<FunctionData> FinishCaptureBind(ClientContext &context, TableFunctionBindInput &input,
                                           unique_ptr<FunctionData> result, vector<LogicalType> &types,
                                           vector<string> &names) {
	// Every bind pairs its column names and types by position.
	PQ_ASSERT(names.size() == types.size());
	auto &bind = result->Cast<PcapBindData>();
	bind.base_column_count = types.size();
	for (idx_t i = 0; i < bind.files.size(); ++i) {
		bind.selected_indices.push_back(i);
	}
	MultiFileOptions options;
	options.auto_detect_hive_partitioning = false;
	options.hive_types_autocast = false;
	const bool has_type_options = BindCaptureOptions(context, input, bind, options);
	if (bind.catalog.empty() && input.named_parameters.count("catalog_validation")) {
		throw BinderException("catalog_validation requires catalog");
	}
	if (has_type_options && !options.hive_partitioning) {
		throw BinderException("Capture partition type options require hive_partitioning=true");
	}
	bind.hive_partitioning = options.hive_partitioning;
	if (!options.hive_partitioning || bind.files.empty()) {
		return result;
	}
	BindHivePartitions(context, bind, options, types, names);
	return result;
}

static void NormalizeBooleanFilter(unique_ptr<Expression> &expression) {
	if (expression->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF &&
	    expression->return_type == LogicalType::BOOLEAN) {
		expression = make_uniq<BoundComparisonExpression>(ExpressionType::COMPARE_EQUAL, std::move(expression),
		                                                  make_uniq<BoundConstantExpression>(Value(true)));
	} else if (expression->type == ExpressionType::OPERATOR_NOT) {
		auto &op = expression->Cast<BoundOperatorExpression>();
		if (op.children.size() == 1 && op.children[0]->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF &&
		    op.children[0]->return_type == LogicalType::BOOLEAN) {
			expression = make_uniq<BoundComparisonExpression>(ExpressionType::COMPARE_EQUAL, std::move(op.children[0]),
			                                                  make_uniq<BoundConstantExpression>(Value(false)));
		}
	} else if (expression->GetExpressionClass() == ExpressionClass::BOUND_CONJUNCTION) {
		for (auto &child : expression->Cast<BoundConjunctionExpression>().children) {
			NormalizeBooleanFilter(child);
		}
	}
}

void PruneCaptureFiles(ClientContext &context, LogicalGet &get, FunctionData *data,
                       vector<unique_ptr<Expression>> &filters) {
	auto &bind = data->Cast<PcapBindData>();
	HivePartitioningFilterInfo filter_info;
	filter_info.filename_enabled = true;
	filter_info.hive_enabled = bind.hive_partitioning;
	MultiFilePushdownInfo info(get);
	for (idx_t i = 0; i < info.column_ids.size(); ++i) {
		const auto column = info.column_ids[i];
		if (column == 0 || (column >= bind.base_column_count && column < bind.types.size())) {
			filter_info.column_map.emplace(get.names[column], i);
		}
	}
	vector<idx_t> selected;
	// Batches bound cancellation latency in DuckDB's scalar file-filter evaluator.
	for (idx_t start = 0; start < bind.selected_indices.size(); start += 512) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		const auto end = MinValue<idx_t>(start + 512, bind.selected_indices.size());
		vector<OpenFileInfo> files;
		for (idx_t i = start; i < end; ++i) {
			files.push_back(bind.files[bind.selected_indices[i]]);
		}
		vector<unique_ptr<Expression>> copies;
		for (auto &filter : filters) {
			copies.push_back(filter->Copy());
		}
		ExtraOperatorInfo extra;
		MultiFilePushdownInfo batch_info(get.table_index, get.names, info.column_ids, extra);
		HivePartitioning::ApplyFiltersToFileList(context, files, copies, filter_info, batch_info);
		if (!extra.file_filters.empty() && get.extra_info.file_filters.find(extra.file_filters) == string::npos) {
			if (!get.extra_info.file_filters.empty()) {
				get.extra_info.file_filters += "; ";
			}
			get.extra_info.file_filters += extra.file_filters;
		}
		idx_t cursor = start;
		for (auto &file : files) {
			while (cursor < end && bind.files[bind.selected_indices[cursor]].path != file.path) {
				++cursor;
			}
			if (cursor == end) {
				throw InternalException("Capture pruning did not preserve input occurrence order");
			}
			selected.push_back(bind.selected_indices[cursor++]);
		}
	}
	bind.selected_indices = std::move(selected);
	get.extra_info.total_files = bind.files.size();
	get.extra_info.filtered_files = bind.selected_indices.size();
	// Keep residual SQL predicates; the helper evaluated copies, not the original filters.
}

void NormalizePacketFilters(ClientContext &context, LogicalGet &get, FunctionData *data,
                            vector<unique_ptr<Expression>> &filters) {
	for (auto &filter : filters) {
		NormalizeBooleanFilter(filter);
	}
	PruneCaptureFiles(context, get, data, filters);
}

InsertionOrderPreservingMap<string> CaptureToString(TableFunctionToStringInput &input) {
	const auto &bind = input.bind_data->Cast<PcapBindData>();
	InsertionOrderPreservingMap<string> result;
	if (!bind.catalog.empty()) {
		result["Catalog Selection"] = "pending execution; timestamp statistics only";
		result["Catalog Validation"] = bind.catalog_immutable ? "immutable" : "strict (scan fallback)";
	}
	result["Scanning Files"] = StringUtil::Format("%llu/%llu", bind.selected_indices.size(), bind.files.size());
	return result;
}

unique_ptr<NodeStatistics> CaptureCardinality(ClientContext &, const FunctionData *data) {
	if (data->Cast<PcapBindData>().selected_indices.empty()) {
		return make_uniq<NodeStatistics>(0, 0);
	}
	return nullptr;
}

void AddCaptureOptions(TableFunction &function) {
	function.named_parameters["compression"] = LogicalType::VARCHAR;
	function.named_parameters["hive_partitioning"] = LogicalType::BOOLEAN;
	function.named_parameters["hive_types"] = LogicalType::ANY;
	function.named_parameters["hive_types_autocast"] = LogicalType::BOOLEAN;
	function.to_string = CaptureToString;
	function.cardinality = CaptureCardinality;
}

} // namespace duckdb
