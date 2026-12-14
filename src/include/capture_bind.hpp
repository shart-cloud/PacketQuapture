#pragma once

#include "capture_reader.hpp"
#include "flow_aggregator.hpp"
#include "pq_assert.hpp"
#include "scan_budget.hpp"
#include "tcp_reassembly.hpp"

#include "duckdb/common/enums/file_compression_type.hpp"
#include "duckdb/common/open_file_info.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/storage/statistics/node_statistics.hpp"

#include <map>

namespace duckdb {

struct PcapBindData : public TableFunctionData {
	// Original occurrences stay immutable: stream IDs use their indexes and count.
	vector<OpenFileInfo> files;
	vector<idx_t> selected_indices;
	vector<LogicalType> types;
	// One entry per base column, in column order. Appended to by each bind.
	vector<uint8_t> column_stages;
	idx_t base_column_count = 0;
	bool hive_partitioning = false;
	vector<string> partition_keys;
	vector<vector<Value>> partition_values;

	void AppendStages(ColumnStage stage, idx_t count) {
		column_stages.insert(column_stages.end(), count, static_cast<uint8_t>(stage));
	}

	// Partition and virtual columns sit past the base columns and decode nothing.
	unsigned StageOf(column_t column) const {
		return column < column_stages.size() ? static_cast<unsigned>(column_stages[column])
		                                     : static_cast<unsigned>(STAGE_PACKET);
	}

	vector<OpenFileInfo> SelectedFiles() const {
		vector<OpenFileInfo> result;
		result.reserve(selected_indices.size());
		for (auto index : selected_indices) {
			result.push_back(files[index]);
		}
		return result;
	}

	bool SetPartition(Vector &output, idx_t row, column_t column, idx_t file_index) const {
		if (column < base_column_count || column >= types.size()) {
			return false;
		}
		PQ_ASSERT(file_index < partition_values.size());
		PQ_ASSERT(column - base_column_count < partition_values[file_index].size());
		output.SetValue(row, partition_values[file_index][column - base_column_count]);
		return true;
	}

	string catalog;
	bool catalog_immutable = false;
	bool dns_scan = false;
	shared_ptr<StreamPlanCount> stream_plan;
	shared_ptr<FlowPlanCount> flow_plan;
	packetquapture::FlowLimits flow_limits;
	bool flow_scan = false;
	packetquapture::TcpReassemblyLimits stream_limits;
	bool stream_scan = false;
	FileCompressionType compression = FileCompressionType::AUTO_DETECT;

	unique_ptr<FunctionData> Copy() const override;
	bool Equals(const FunctionData &other_p) const override;
};

struct PacketFilterDefinition {
	column_t column;
	unique_ptr<TableFilter> filter;
};

struct PcapGlobalState : public CaptureGlobalState {
	explicit PcapGlobalState(vector<idx_t> selected)
	    : selected_indices(std::move(selected)), scheduler(selected_indices.size()) {
	}

	idx_t MaxThreads() const override {
		return scheduler.MaxThreads();
	}

	vector<idx_t> selected_indices;
	map<string, idx_t> catalog_reasons;
	FileScheduler scheduler;
	vector<column_t> column_ids;
	CaptureScanOptions options;
	vector<PacketFilterDefinition> filters;
};

struct PcapLocalState : public LocalTableFunctionState {
	idx_t file_index = 0;
	CaptureScanOptions options;
	vector<unique_ptr<PacketFilter>> filters;
	unique_ptr<CaptureReader> reader;
	PacketRecord record; // reused for every packet
};

unique_ptr<FunctionData> PcapBind(ClientContext &context, TableFunctionBindInput &input,
                                  vector<LogicalType> &return_types, vector<string> &names);
unique_ptr<FunctionData> FinishCaptureBind(ClientContext &context, TableFunctionBindInput &input,
                                           unique_ptr<FunctionData> result, vector<LogicalType> &types,
                                           vector<string> &names);

template <table_function_bind_t BIND>
inline unique_ptr<FunctionData> BindCapture(ClientContext &context, TableFunctionBindInput &input,
                                            vector<LogicalType> &types, vector<string> &names) {
	auto result = BIND(context, input, types, names);
	return FinishCaptureBind(context, input, std::move(result), types, names);
}

int64_t IdleTimeoutMicros(const Value &value, const char *what);
void BindStreamOptions(FunctionData &result, const TableFunctionBindInput &input);
FileCompressionType ParseCompressionOption(const Value &value);

void PruneCaptureFiles(ClientContext &context, LogicalGet &get, FunctionData *data,
                       vector<unique_ptr<Expression>> &filters);
void NormalizePacketFilters(ClientContext &context, LogicalGet &get, FunctionData *data,
                            vector<unique_ptr<Expression>> &filters);
InsertionOrderPreservingMap<string> CaptureToString(TableFunctionToStringInput &input);
unique_ptr<NodeStatistics> CaptureCardinality(ClientContext &, const FunctionData *data);
void AddCaptureOptions(TableFunction &function);

} // namespace duckdb
