#include "inventory_reader.hpp"
#include "capture_inventory.hpp"
#include "scan_budget.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/multi_file/multi_file_reader.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/function_set.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/qualified_name.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/filter/conjunction_filter.hpp"
#include "duckdb/planner/filter/constant_filter.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"
#include "duckdb/storage/table/scan_state.hpp"
#include "duckdb/transaction/duck_transaction.hpp"

#include <atomic>

namespace duckdb {

enum InventoryColumn : idx_t {
	IC_FILE,
	IC_INPUT,
	IC_ID_TYPE,
	IC_ID,
	IC_STRENGTH,
	IC_SIZE,
	IC_MTIME,
	IC_FORMAT,
	IC_LINKS,
	IC_PACKETS,
	IC_MIN,
	IC_MAX,
	IC_NULLS,
	IC_CAPTURED,
	IC_REPORTED,
	IC_DETAIL,
	IC_IPV4,
	IC_IPV6,
	IC_TCP,
	IC_UDP,
	IC_OTHER,
	IC_MALFORMED,
	IC_UNSUPPORTED,
	IC_FRAGMENTS,
	IC_STATUS,
	IC_ERROR,
	IC_TIME,
	IC_SCAN_TIME,
	IC_SCHEMA,
	IC_SEMANTICS,
	IC_STABLE,
	IC_REUSED,
	IC_VALIDATION,
	IC_REASON,
	IC_COUNT
};
static void InventorySchema(vector<LogicalType> &types, vector<string> &names) {
	types.clear();
	names.clear();
	auto column = [&](const char *name, const LogicalType &type) {
		names.emplace_back(name);
		types.push_back(type);
	};
	column("filename", LogicalType::VARCHAR);
	column("input_index", LogicalType::UBIGINT);
	column("identity_type", LogicalType::VARCHAR);
	column("identity_value", LogicalType::VARCHAR);
	column("identity_strength", LogicalType::VARCHAR);
	column("file_size", LogicalType::UBIGINT);
	column("modification_time", LogicalType::TIMESTAMP);
	column("capture_format", LogicalType::VARCHAR);
	column("link_types", LogicalType::LIST(LogicalType::UINTEGER));
	column("packet_count", LogicalType::UBIGINT);
	column("min_timestamp", LogicalType::TIMESTAMP);
	column("max_timestamp", LogicalType::TIMESTAMP);
	column("timestamp_null_count", LogicalType::UBIGINT);
	column("captured_bytes", LogicalType::UBIGINT);
	column("reported_bytes", LogicalType::UBIGINT);
	column("detail", LogicalType::VARCHAR);
	column("ipv4_packets", LogicalType::UBIGINT);
	column("ipv6_packets", LogicalType::UBIGINT);
	column("tcp_packets", LogicalType::UBIGINT);
	column("udp_packets", LogicalType::UBIGINT);
	column("other_protocol_packets", LogicalType::UBIGINT);
	column("malformed_packets", LogicalType::UBIGINT);
	column("unsupported_packets", LogicalType::UBIGINT);
	column("fragment_packets", LogicalType::UBIGINT);
	column("scan_status", LogicalType::VARCHAR);
	column("scan_error", LogicalType::VARCHAR);
	column("inventory_time", LogicalType::TIMESTAMP);
	column("source_scan_time", LogicalType::TIMESTAMP);
	column("schema_version", LogicalType::UINTEGER);
	column("semantic_version", LogicalType::UINTEGER);
	column("metadata_unchanged", LogicalType::BOOLEAN);
	column("reused", LogicalType::BOOLEAN);
	column("catalog_validation", LogicalType::VARCHAR);
	column("reuse_reason", LogicalType::VARCHAR);
	PQ_ASSERT(names.size() == types.size());
	PQ_ASSERT(names.size() == IC_COUNT);
}
struct InventoryBindData : public TableFunctionData {
	vector<string> paths;
	bool protocols = false, report = false, immutable = false;
	FileCompressionType compression = FileCompressionType::AUTO_DETECT;
	string previous;
	shared_ptr<InventoryPlanCount> plan;
	unique_ptr<FunctionData> Copy() const override {
		auto result = make_uniq<InventoryBindData>();
		result->paths = paths;
		result->protocols = protocols;
		result->report = report;
		result->immutable = immutable;
		result->compression = compression;
		result->previous = previous;
		result->plan = plan;
		if (plan) {
			plan->scans.fetch_add(1);
		}
		return std::move(result);
	}
	bool Equals(const FunctionData &other_p) const override {
		auto &other = other_p.Cast<InventoryBindData>();
		return paths == other.paths && protocols == other.protocols && report == other.report &&
		       immutable == other.immutable && compression == other.compression && previous == other.previous;
	}
};
static TableCatalogEntry &InventoryCatalog(ClientContext &context, const string &name, vector<StorageIndex> &columns) {
	auto qualified = QualifiedName::Parse(name);
	Binder::BindSchemaOrCatalog(context, qualified.catalog, qualified.schema);
	auto &table = Catalog::GetEntry<TableCatalogEntry>(context, qualified.catalog, qualified.schema, qualified.name);
	if (!table.IsDuckTable()) {
		throw BinderException("previous_catalog must name a native DuckDB table");
	}
	vector<LogicalType> types;
	vector<string> names;
	InventorySchema(types, names);
	for (idx_t i = 0; i < names.size(); ++i) {
		auto index = table.GetColumnIndex(names[i]);
		auto &column = table.GetColumn(index);
		if (column.Generated() || column.Type() != types[i]) {
			throw BinderException("Incompatible inventory catalog column '%s': expected stored %s", names[i],
			                      types[i].ToString());
		}
		columns.push_back(table.GetStorageIndex(ColumnIndex(index.index)));
	}
	return table;
}
string BindInventoryCatalog(ClientContext &context, const string &name) {
	vector<StorageIndex> columns;
	auto &table = InventoryCatalog(context, name, columns);
	QualifiedName resolved;
	resolved.catalog = table.catalog.GetName();
	resolved.schema = table.schema.name;
	resolved.name = table.name;
	return resolved.ToString();
}
// A remote locator names the same object on every read only without a query
// string or fragment (signed or versioned URLs) and without user information in
// its authority. One rule serves inventory and catalog pruning, so a locator
// either may be summarised and later trusted, or neither.
static bool StableRemoteLocator(const string &path) {
	PQ_ASSERT(FileSystem::IsRemoteFile(path));
	if (path.find('?') != string::npos || path.find('#') != string::npos) {
		return false;
	}
	auto authority = path.find("://");
	auto end = authority == string::npos ? 0 : path.find('/', authority + 3);
	auto at = path.find('@', authority == string::npos ? 0 : authority + 3);
	return at == string::npos || (end != string::npos && at > end);
}
static void ValidateInventoryLocator(const string &path) {
	if (FileSystem::IsRemoteFile(path) && !StableRemoteLocator(path)) {
		throw InvalidInputException("Inventory requires stable remote locators without query strings, fragments, or "
		                            "user information; use DuckDB credentials");
	}
}
static unique_ptr<FunctionData> InventoryBind(ClientContext &context, TableFunctionBindInput &input,
                                              vector<LogicalType> &types, vector<string> &names) {
	auto result = make_uniq<InventoryBindData>();
	result->paths = MultiFileReader::Create(input.table_function)->ParsePaths(input.inputs[0]);
	for (const auto &path : result->paths) {
		ValidateInventoryLocator(path);
	}
	for (auto &entry : input.named_parameters) {
		if (entry.second.IsNull()) {
			throw BinderException("Inventory option '%s' must not be NULL", entry.first);
		}
		auto value = entry.second.GetValue<string>();
		if (StringUtil::CIEquals(entry.first, "previous_catalog")) {
			result->previous = BindInventoryCatalog(context, value);
		} else if (StringUtil::CIEquals(entry.first, "compression")) {
			result->compression = ParseCompressionOption(entry.second);
		} else {
			value = StringUtil::Lower(value);
			if (StringUtil::CIEquals(entry.first, "detail")) {
				if (value != "framing" && value != "protocols") {
					throw BinderException("detail must be framing or protocols");
				}
				result->protocols = value == "protocols";
			} else if (StringUtil::CIEquals(entry.first, "on_error")) {
				if (value != "error" && value != "report") {
					throw BinderException("on_error must be error or report");
				}
				result->report = value == "report";
			} else if (StringUtil::CIEquals(entry.first, "catalog_validation")) {
				if (value != "strict" && value != "immutable") {
					throw BinderException("catalog_validation must be strict or immutable");
				}
				result->immutable = value == "immutable";
			} else {
				// DuckDB rejects options the function did not register.
				throw InternalException("Unhandled capture_inventory option '%s'", entry.first);
			}
		}
	}
	InventorySchema(types, names);
	result->plan =
	    context.registered_state->GetOrCreate<InventoryPlanRegistry>("packetquapture_inventory_plans")->Register();
	return std::move(result);
}
static vector<OpenFileInfo> InventoryFiles(ClientContext &context, const InventoryBindData &bind) {
	vector<OpenFileInfo> files;
	auto reader = MultiFileReader::CreateDefault("capture_inventory");
	for (const auto &path : bind.paths) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		if (FileSystem::HasGlob(path)) {
			auto expanded = reader->CreateFileList(context, vector<string> {path})->GetAllFiles();
			for (auto &file : expanded) {
				ValidateInventoryLocator(file.path);
				files.push_back(std::move(file));
			}
		} else {
			files.emplace_back(path);
		}
	}
	auto &fs = FileSystem::GetFileSystem(context);
	for (auto &file : files) {
		if (!FileSystem::IsRemoteFile(file.path)) {
			file.path = fs.CanonicalizePath(file.path);
		}
	}
	return files;
}
struct InventoryPrevious {
	vector<Value> row;
	bool conflict = false;
};
// Native Values retained outside DuckDB vectors are conservatively charged, with
// an explicit snapshot cap. This is metadata, not a second capture cache.
constexpr idx_t INVENTORY_SNAPSHOT_BYTES = 64ULL * 1024 * 1024;
class InventorySnapshotMemory {
public:
	explicit InventorySnapshotMemory(ClientContext &context) : manager(BufferManager::GetBufferManager(context)) {
	}
	~InventorySnapshotMemory() {
		if (used) {
			manager.FreeReservedMemory(used);
		}
	}
	void Add(idx_t bytes) {
		PQ_ASSERT(used <= INVENTORY_SNAPSHOT_BYTES);
		if (bytes > INVENTORY_SNAPSHOT_BYTES - used) {
			throw OutOfMemoryException("Inventory previous_catalog snapshot exceeds %llu MiB",
			                           INVENTORY_SNAPSHOT_BYTES / (1024 * 1024));
		}
		manager.ReserveMemory(bytes);
		used += bytes;
	}

private:
	BufferManager &manager;
	idx_t used = 0;
};
static bool InventoryAgreement(const vector<Value> &a, const vector<Value> &b) {
	for (idx_t i = IC_ID_TYPE; i <= IC_STABLE; ++i) {
		if (i == IC_TIME || i == IC_SCAN_TIME) {
			continue;
		}
		if (!Value::NotDistinctFrom(a[i], b[i])) {
			return false;
		}
	}
	return true;
}
// Reads the catalog rows for the wanted files. The range of wanted filenames goes
// to the storage scan as a filter, so row groups outside it are skipped by their
// zone maps and the rest are filtered vectorised, not a Value per row; the
// wanted check below stays as the exact test. (Raw storage scans support
// constant comparisons, not IN.) The loop ends when the transaction's snapshot
// runs out.
// Copies catalog row n into values; returns the memory the copy holds, charged
// conservatively as Values are larger than their payload.
static idx_t SnapshotRow(DataChunk &chunk, idx_t n, const string &file, vector<Value> &values) {
	idx_t bytes = 512 + file.size() * 2;
	for (idx_t c = 0; c < IC_COUNT; ++c) {
		auto value = chunk.GetValue(c, n);
		bytes += sizeof(Value) * 2;
		if (!value.IsNull() && value.type().id() == LogicalTypeId::VARCHAR) {
			bytes += StringValue::Get(value).size() * 2;
		}
		if (!value.IsNull() && c == IC_LINKS) {
			bytes += ListValue::GetChildren(value).size() * sizeof(Value) * 2;
		}
		values.push_back(std::move(value));
	}
	return bytes;
}

static void LoadInventorySnapshot(ClientContext &context, TableCatalogEntry &table, const vector<StorageIndex> &ids,
                                  const vector<OpenFileInfo> &files, InventorySnapshotMemory &snapshot_memory,
                                  unordered_map<string, InventoryPrevious> &previous) {
	PQ_ASSERT(ids.size() == IC_COUNT);
	PQ_ASSERT(!files.empty());
	unordered_set<string> wanted;
	string lowest = files[0].path, highest = files[0].path;
	for (const auto &file : files) {
		if (wanted.insert(file.path).second) {
			snapshot_memory.Add(128 + file.path.size() * 2);
			lowest = MinValue(lowest, file.path);
			highest = MaxValue(highest, file.path);
		}
	}
	auto &transaction = DuckTransaction::Get(context, table.catalog);
	auto &storage = table.GetStorage();
	TableFilterSet filters;
	auto range = make_uniq<ConjunctionAndFilter>();
	range->child_filters.push_back(
	    make_uniq<ConstantFilter>(ExpressionType::COMPARE_GREATERTHANOREQUALTO, Value(lowest)));
	range->child_filters.push_back(
	    make_uniq<ConstantFilter>(ExpressionType::COMPARE_LESSTHANOREQUALTO, Value(highest)));
	filters.PushFilter(ColumnIndex(IC_FILE), std::move(range));
	TableScanState scan;
	storage.InitializeScan(context, transaction, scan, ids, &filters);
	vector<LogicalType> types;
	vector<string> names;
	InventorySchema(types, names);
	DataChunk chunk;
	chunk.Initialize(context, types);
	while (true) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		chunk.Reset();
		storage.Scan(transaction, chunk, scan);
		if (!chunk.size()) {
			break;
		}
		for (idx_t n = 0; n < chunk.size(); ++n) {
			auto file_value = chunk.GetValue(IC_FILE, n);
			if (file_value.IsNull()) {
				continue;
			}
			// Read once: the name is looked up, charged and stored for each row.
			const auto file = file_value.GetValue<string>();
			if (!wanted.count(file)) {
				continue;
			}
			vector<Value> values;
			const idx_t bytes = SnapshotRow(chunk, n, file, values);
			auto found = previous.find(file);
			if (found == previous.end()) {
				snapshot_memory.Add(bytes);
				InventoryPrevious entry;
				entry.row = std::move(values);
				previous.emplace(file, std::move(entry));
			} else if (!InventoryAgreement(found->second.row, values)) {
				found->second.conflict = true;
			}
		}
	}
}
struct InventoryGlobalState : public CaptureGlobalState {
	InventoryGlobalState(ClientContext &context, const InventoryBindData &bind)
	    : files(InventoryFiles(context, bind)), scheduler(files.size()), snapshot_memory(context) {
		options.inventory_scan = true;
		options.compression = bind.compression;
		options.decode_depth =
		    bind.protocols ? packetquapture::DecodeDepth::TRANSPORT : packetquapture::DecodeDepth::NONE;
		budget =
		    context.registered_state->GetOrCreate<InventoryQueryBudget>("packetquapture_inventory_budget", context);
		bind.plan->sealed.store(true);
		PQ_ASSERT(bind.plan->scans.load() > 0); // bind registered this scan
		max_workers = MinValue<idx_t>(MaxValue<idx_t>(1, files.size()),
		                              MaxValue<idx_t>(1, budget->Slots() / bind.plan->scans.load()));
		if (!files.empty()) {
			initial = make_uniq<InventoryReservation>(budget);
			if (!initial->Acquired()) {
				throw OutOfMemoryException("PacketQuapture cannot reserve %llu MiB for an inventory worker; increase "
				                           "packetquapture_inventory_memory_mb or memory_limit",
				                           INVENTORY_WORKER_BYTES / (1024 * 1024));
			}
		}
		if (!bind.previous.empty() && !files.empty()) {
			vector<StorageIndex> ids;
			auto &table = InventoryCatalog(context, bind.previous, ids);
			LoadInventorySnapshot(context, table, ids, files, snapshot_memory, previous);
		}
		progress.Initialize(context, files, true, bind.compression);
	}
	idx_t MaxThreads() const override {
		return max_workers;
	}
	unique_ptr<InventoryReservation> Admit() {
		lock_guard<mutex> guard(lock);
		if (admitted >= max_workers) {
			return nullptr;
		}
		++admitted;
		PQ_ASSERT(admitted <= max_workers);
		if (initial) {
			return std::move(initial);
		}
		auto result = make_uniq<InventoryReservation>(budget);
		if (!result->Acquired()) {
			// The slot goes back, so a later worker can still try the budget.
			--admitted;
			return nullptr;
		}
		return result;
	}
	void Drained() {
		if (drained.fetch_add(1) + 1 == files.size()) {
			progress.Finish();
		}
	}
	vector<OpenFileInfo> files;
	FileScheduler scheduler;
	InventorySnapshotMemory snapshot_memory;
	unordered_map<string, InventoryPrevious> previous;
	shared_ptr<InventoryQueryBudget> budget;
	unique_ptr<InventoryReservation> initial;
	idx_t max_workers = 1, admitted = 0;
	std::atomic<idx_t> drained {0};
	mutex lock;
	vector<column_t> columns;
	CaptureScanOptions options;
};
struct InventoryLocalState : public LocalTableFunctionState {
	unique_ptr<InventoryReservation> reservation;
	bool initialized = false;
};
static unique_ptr<LocalTableFunctionState> InventoryInitLocal(ExecutionContext &, TableFunctionInitInput &,
                                                              GlobalTableFunctionState *) {
	return make_uniq<InventoryLocalState>();
}
static unique_ptr<GlobalTableFunctionState> InventoryInit(ClientContext &context, TableFunctionInitInput &input) {
	auto result = make_uniq<InventoryGlobalState>(context, input.bind_data->Cast<InventoryBindData>());
	result->columns = input.column_ids;
	return std::move(result);
}
static void InventoryIdentityValues(vector<Value> &row, const CaptureIdentity &identity) {
	row[IC_ID_TYPE] = Value(identity.backend);
	string encoded;
	const char *hex = "0123456789abcdef";
	for (unsigned char byte : identity.tag) {
		encoded.push_back(hex[byte >> 4]);
		encoded.push_back(hex[byte & 15]);
	}
	row[IC_ID] = identity.tag.empty() ? Value(LogicalType::VARCHAR) : Value(encoded);
	row[IC_STRENGTH] = Value(identity.Known() ? "weak" : "unavailable");
	row[IC_SIZE] = identity.size < 0 ? Value(LogicalType::UBIGINT) : Value::UBIGINT(identity.size);
	row[IC_MTIME] =
	    Timestamp::IsFinite(identity.modified) ? Value::TIMESTAMP(identity.modified) : Value(LogicalType::TIMESTAMP);
}
// Whether a file's identity now matches a catalog row's. The one rule for reuse
// in capture_inventory and for pruning in read_pcap(catalog=...), so a summary
// trusted by one is trusted by the other.
static bool InventoryIdentityMatches(const CaptureIdentity &identity, const vector<Value> &current,
                                     const vector<Value> &old) {
	PQ_ASSERT(current.size() == IC_COUNT);
	PQ_ASSERT(old.size() == IC_COUNT);
	if (!identity.Known()) {
		return false;
	}
	for (idx_t col = IC_ID_TYPE; col <= IC_MTIME; ++col) {
		if (!Value::NotDistinctFrom(current[col], old[col])) {
			return false;
		}
	}
	return true;
}
static bool InventoryValidPrevious(const vector<Value> &row, bool protocols) {
	auto equal = [&](idx_t col, Value value) {
		return Value::NotDistinctFrom(row[col], value);
	};
	if (!equal(IC_SCHEMA, Value::UINTEGER(1)) || !equal(IC_SEMANTICS, Value::UINTEGER(1)) ||
	    !equal(IC_STATUS, Value("complete")) || !equal(IC_STABLE, Value(true)) || !row[IC_ERROR].IsNull()) {
		return false;
	}
	if (!equal(IC_DETAIL, Value("protocols")) && (protocols || !equal(IC_DETAIL, Value("framing")))) {
		return false;
	}
	if (!equal(IC_FORMAT, Value("pcap")) && !equal(IC_FORMAT, Value("pcapng"))) {
		return false;
	}
	for (idx_t col : {IC_PACKETS, IC_NULLS, IC_CAPTURED, IC_REPORTED, IC_LINKS}) {
		if (row[col].IsNull()) {
			return false;
		}
	}
	auto packets = row[IC_PACKETS].GetValue<uint64_t>(), nulls = row[IC_NULLS].GetValue<uint64_t>();
	if (nulls > packets || row[IC_MIN].IsNull() != row[IC_MAX].IsNull() || row[IC_MIN].IsNull() != (nulls == packets)) {
		return false;
	}
	if (row[IC_SCAN_TIME].IsNull() || !Timestamp::IsFinite(row[IC_SCAN_TIME].GetValue<timestamp_t>())) {
		return false;
	}
	if (!row[IC_MIN].IsNull() && (!Timestamp::IsFinite(row[IC_MIN].GetValue<timestamp_t>()) ||
	                              !Timestamp::IsFinite(row[IC_MAX].GetValue<timestamp_t>()) ||
	                              row[IC_MIN].GetValue<timestamp_t>() > row[IC_MAX].GetValue<timestamp_t>())) {
		return false;
	}
	const auto &links = ListValue::GetChildren(row[IC_LINKS]);
	// Link types are 16 bits, so a summary can list at most 65536 of them.
	if ((packets && links.empty()) || links.size() > 65536) {
		return false;
	}
	uint32_t last = 0;
	bool first = true;
	for (const auto &link : links) {
		if (link.IsNull()) {
			return false;
		}
		auto value = link.GetValue<uint32_t>();
		if (!first && value <= last) {
			return false;
		}
		first = false;
		last = value;
	}
	if (equal(IC_DETAIL, Value("protocols"))) {
		for (idx_t col = IC_IPV4; col <= IC_FRAGMENTS; ++col) {
			if (row[col].IsNull() || row[col].GetValue<uint64_t>() > packets) {
				return false;
			}
		}
		auto remaining = packets;
		for (idx_t col : {IC_TCP, IC_UDP, IC_MALFORMED, IC_UNSUPPORTED, IC_FRAGMENTS}) {
			auto count = row[col].GetValue<uint64_t>();
			if (count > remaining) {
				return false;
			}
			remaining -= count;
		}
		if (remaining || row[IC_OTHER].GetValue<uint64_t>() > row[IC_UNSUPPORTED].GetValue<uint64_t>()) {
			return false;
		}
	}
	return true;
}
// Accept only the static scalar timestamp filters whose statistics semantics we
// have tested. Unknown/dynamic/expression filters remain ordinary row filters.
static bool CatalogTimestampFilter(const TableFilter &filter) {
	switch (filter.filter_type) {
	case TableFilterType::IS_NULL:
	case TableFilterType::IS_NOT_NULL:
		return true;
	case TableFilterType::CONSTANT_COMPARISON: {
		auto &constant = filter.Cast<ConstantFilter>();
		return constant.constant.type() == LogicalType::TIMESTAMP;
	}
	case TableFilterType::CONJUNCTION_AND:
	case TableFilterType::CONJUNCTION_OR: {
		auto &conjunction = static_cast<const ConjunctionFilter &>(filter);
		if (conjunction.child_filters.empty()) {
			return false;
		}
		for (auto &child : conjunction.child_filters) {
			if (!CatalogTimestampFilter(*child)) {
				return false;
			}
		}
		return true;
	}
	default:
		return false;
	}
}
// Why a catalog summary cannot be trusted for this file's backend, or null when
// it can. Only local and HTTP(S) have measured freshness behavior for this
// milestone. S3/other backends fall back until provider tests pass.
static const char *CatalogBackendRefusal(ClientContext &context, const string &path) {
	if (!FileSystem::IsRemoteFile(path)) {
		return nullptr;
	}
	const char *refusal = nullptr;
	if (!StringUtil::StartsWith(path, "http://") && !StringUtil::StartsWith(path, "https://")) {
		return "unverified remote backend";
	}
	Value cached;
	if (context.TryGetCurrentSetting("enable_http_metadata_cache", cached) &&
	    (cached.IsNull() || cached.GetValue<bool>())) {
		refusal = "metadata cache enabled";
	}
	if (!StableRemoteLocator(path)) {
		refusal = "unstable remote locator";
	}
	return refusal;
}

// Whether a summary proves the file has no rows the time filter could keep.
static bool CatalogTimeExcludes(const vector<Value> &summary, const TableFilter &time_filter) {
	auto stats = NumericStats::CreateUnknown(LogicalType::TIMESTAMP);
	auto packets = summary[IC_PACKETS].GetValue<uint64_t>();
	auto nulls = summary[IC_NULLS].GetValue<uint64_t>();
	PQ_ASSERT(nulls <= packets); // InventoryValidPrevious checked it
	stats.Set(nulls ? StatsInfo::CAN_HAVE_NULL_VALUES : StatsInfo::CANNOT_HAVE_NULL_VALUES);
	stats.Set(packets > nulls ? StatsInfo::CAN_HAVE_VALID_VALUES : StatsInfo::CANNOT_HAVE_VALID_VALUES);
	if (packets > nulls) {
		NumericStats::SetMin(stats, summary[IC_MIN]);
		NumericStats::SetMax(stats, summary[IC_MAX]);
	}
	return packets == 0 || time_filter.CheckStatistics(stats) == FilterPropagateResult::FILTER_ALWAYS_FALSE;
}

// Decides one file of a pruned scan: exclude is set when its summary proves the
// time filter keeps none of its rows. Returns the reason, for EXPLAIN.
static string CatalogDecision(ClientContext &context, const OpenFileInfo &file,
                              const unordered_map<string, InventoryPrevious> &previous, const TableFilter &time_filter,
                              bool &exclude) {
	exclude = false;
	auto found = previous.find(file.path);
	if (found == previous.end()) {
		return "no matching summary";
	}
	const auto &old = found->second;
	if (old.conflict) {
		return "conflicting summaries";
	}
	if (!InventoryValidPrevious(old.row, false)) {
		return "incompatible summary";
	}
	const char *refusal = CatalogBackendRefusal(context, file.path);
	if (refusal != nullptr) {
		return refusal;
	}
	auto &fs = FileSystem::GetFileSystem(context);
	if (fs.IsPipe(file.path)) {
		throw InvalidInputException("Catalog validation requires seekable capture files");
	}
	auto handle = fs.OpenFile(file, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	if (!handle->CanSeek() || handle->IsPipe()) {
		throw InvalidInputException("Catalog validation requires seekable capture files");
	}
	auto identity = ReadCaptureIdentity(fs, *handle);
	vector<LogicalType> types;
	vector<string> names;
	InventorySchema(types, names);
	vector<Value> current;
	for (auto &type : types) {
		current.emplace_back(type);
	}
	InventoryIdentityValues(current, identity);
	if (!InventoryIdentityMatches(identity, current, old.row)) {
		return "identity mismatch or unavailable";
	}
	exclude = CatalogTimeExcludes(old.row, time_filter);
	return exclude ? "time excluded" : "time may match";
}

vector<idx_t> SelectCatalogFiles(ClientContext &context, const PcapBindData &bind, TableFunctionInitInput &input,
                                 map<string, idx_t> &reasons) {
	if (bind.catalog.empty() || bind.selected_indices.empty()) {
		return bind.selected_indices;
	}
	// Re-resolve the table in the execution's transaction, even in strict mode.
	vector<StorageIndex> ids;
	auto &table = InventoryCatalog(context, bind.catalog, ids);
	const TableFilter *time_filter = nullptr;
	if (input.filters) {
		for (auto &entry : input.filters->filters) {
			if (input.column_ids[entry.first] == PCAP_TIMESTAMP_COLUMN && CatalogTimestampFilter(*entry.second)) {
				time_filter = entry.second.get();
			}
		}
	}
	if (!bind.catalog_immutable || !time_filter) {
		reasons[!bind.catalog_immutable ? "strict requires scan" : "no supported time filter"] =
		    bind.selected_indices.size();
		return bind.selected_indices;
	}
	auto &fs = FileSystem::GetFileSystem(context);
	vector<OpenFileInfo> candidates;
	for (auto index : bind.selected_indices) {
		auto file = bind.files[index];
		if (!FileSystem::IsRemoteFile(file.path)) {
			file.path = fs.CanonicalizePath(file.path);
		}
		candidates.push_back(std::move(file));
	}
	InventorySnapshotMemory memory(context);
	unordered_map<string, InventoryPrevious> previous;
	LoadInventorySnapshot(context, table, ids, candidates, memory, previous);
	vector<idx_t> selected;
	for (idx_t n = 0; n < candidates.size(); ++n) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		auto &file = candidates[n];
		bool exclude = false;
		const auto reason = CatalogDecision(context, file, previous, *time_filter, exclude);
		++reasons[reason];
		if (!exclude) {
			selected.push_back(bind.selected_indices[n]);
		}
	}
	return selected;
}
static InsertionOrderPreservingMap<string> CatalogDynamicToString(TableFunctionDynamicToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	if (!input.global_state || input.bind_data->Cast<PcapBindData>().catalog.empty()) {
		return result;
	}
	auto &global = input.global_state->Cast<PcapGlobalState>();
	result["Runtime Selected Files"] = StringUtil::Format("%llu", global.selected_indices.size());
	for (auto &reason : global.catalog_reasons) {
		result["Catalog: " + reason.first] = StringUtil::Format("%llu", reason.second);
	}
	return result;
}
void AddCatalogOptions(TableFunction &function) {
	function.named_parameters["catalog"] = LogicalType::VARCHAR;
	function.named_parameters["catalog_validation"] = LogicalType::VARCHAR;
	function.dynamic_to_string = CatalogDynamicToString;
}

// The row's columns that do not depend on reading the file.
static vector<Value> InventoryRow(const InventoryBindData &bind, const OpenFileInfo &file, idx_t index,
                                  const vector<LogicalType> &types) {
	vector<Value> row;
	for (const auto &type : types) {
		row.emplace_back(type);
	}
	row[IC_FILE] = Value(file.path);
	row[IC_INPUT] = Value::UBIGINT(index + 1);
	row[IC_DETAIL] = Value(bind.protocols ? "protocols" : "framing");
	row[IC_TIME] = Value::TIMESTAMP(Timestamp::GetCurrentTimestamp());
	row[IC_SCAN_TIME] = row[IC_TIME];
	row[IC_SCHEMA] = Value::UINTEGER(1);
	row[IC_SEMANTICS] = Value::UINTEGER(1);
	row[IC_REUSED] = Value(false);
	row[IC_VALIDATION] = Value(bind.immutable ? "immutable" : "strict");
	row[IC_REASON] = Value(bind.previous.empty() ? "no_previous_catalog" : "no_matching_summary");
	return row;
}

// Fills the row from the previous catalog's summary when catalog_validation is
// immutable and the file's identity still matches it; otherwise records why not.
static bool ReuseInventorySummary(const InventoryBindData &bind, InventoryGlobalState &global, idx_t index,
                                  const CaptureIdentity &identity, vector<Value> &row) {
	auto found = global.previous.find(global.files[index].path);
	if (found == global.previous.end()) {
		return false;
	}
	const auto &old = found->second;
	row[IC_REASON] = Value(!bind.immutable ? "strict_requires_scan"
	                       : old.conflict  ? "conflicting_summaries"
	                                       : "incompatible_summary");
	if (!bind.immutable || old.conflict || !InventoryValidPrevious(old.row, bind.protocols)) {
		return false;
	}
	if (!InventoryIdentityMatches(identity, row, old.row)) {
		row[IC_REASON] = Value("identity_changed_or_unavailable");
		return false;
	}
	for (idx_t col = IC_FORMAT; col <= IC_FRAGMENTS; ++col) {
		row[col] = old.row[col];
	}
	row[IC_DETAIL] = Value(bind.protocols ? "protocols" : "framing");
	if (!bind.protocols) {
		for (idx_t col = IC_IPV4; col <= IC_FRAGMENTS; ++col) {
			row[col] = Value(LogicalType::UBIGINT);
		}
	}
	row[IC_STATUS] = Value("complete");
	row[IC_STABLE] = Value(true);
	row[IC_REUSED] = Value(true);
	row[IC_SCAN_TIME] = old.row[IC_SCAN_TIME];
	row[IC_REASON] = Value("immutable_metadata_match");
	// As the reader does: progress counts files only while it is enabled, so a
	// reused file is counted on the same terms.
	if (global.progress.Enabled()) {
		global.progress.CheckSize(index, true, identity.size < 0 ? 0 : identity.size);
		if (identity.size >= 0) {
			global.progress.Advance(identity.size);
		}
		global.progress.CompleteFile();
	}
	return true;
}

// The totals a full read of the file produced.
static void SetInventoryTotals(const InventoryBindData &bind, CaptureReader &reader, const InventoryTotals &totals,
                               vector<Value> &row) {
	row[IC_FORMAT] = Value(reader.InventoryFormat());
	vector<Value> links;
	for (auto link : reader.InventoryLinks()) {
		links.push_back(Value::UINTEGER(link));
	}
	row[IC_LINKS] = Value::LIST(LogicalType::UINTEGER, links);
	row[IC_PACKETS] = Value::UBIGINT(totals.packets);
	row[IC_NULLS] = Value::UBIGINT(totals.null_timestamps);
	row[IC_CAPTURED] = Value::UBIGINT(totals.captured);
	row[IC_REPORTED] = Value::UBIGINT(totals.reported);
	if (totals.timed) {
		row[IC_MIN] = Value::TIMESTAMP(totals.minimum);
		row[IC_MAX] = Value::TIMESTAMP(totals.maximum);
	}
	if (bind.protocols) {
		const uint64_t counts[] = {totals.ipv4,  totals.ipv6,      totals.tcp,         totals.udp,
		                           totals.other, totals.malformed, totals.unsupported, totals.fragments};
		static_assert(IC_FRAGMENTS - IC_IPV4 + 1 == 8, "counts[] lists one value per protocol column");
		for (idx_t i = 0; i < 8; ++i) {
			row[IC_IPV4 + i] = Value::UBIGINT(counts[i]);
		}
	}
	row[IC_STATUS] = Value(reader.SawTruncatedTail() ? "truncated" : "complete");
}

// Reads the whole file, then checks its identity did not change while it was
// read; changed is set when it did.
static void ScanInventory(ClientContext &context, const InventoryBindData &bind, InventoryGlobalState &global,
                          idx_t index, const CaptureIdentity &identity, vector<Value> &row, bool &changed) {
	auto &fs = FileSystem::GetFileSystem(context);
	const auto &file = global.files[index];
	CaptureReader reader(context, file, global.options, &global.progress, index);
	auto before = reader.InventoryBefore();
	InventoryIdentityValues(row, before);
	InventoryTotals totals;
	PacketRecord record;
	while (reader.Next(record)) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		totals.Observe(record.has_timestamp, record.timestamp, record.captured_length, record.original_length,
		               record.decoded, bind.protocols);
	}
	auto after = reader.InventoryAfter();
	auto verify = fs.OpenFile(file, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
	auto current = ReadCaptureIdentity(fs, *verify);
	changed = !identity.Same(before) || !before.Same(after) || !after.Same(current);
	if (changed) {
		throw InvalidInputException("Capture identity changed during inventory");
	}
	SetInventoryTotals(bind, reader, totals, row);
	row[IC_STABLE] = before.Known() ? Value(true) : Value(LogicalType::BOOLEAN);
}

// With on_error=report, a capture's own failure becomes its row. An interrupt,
// exhausted memory or a broken invariant fails the query instead: report is for
// bad files, not for bugs in this code or the engine.
static void ReportInventoryError(const InventoryBindData &bind, const OpenFileInfo &file,
                                 const vector<LogicalType> &types, const ErrorData &error, bool changed,
                                 vector<Value> &row) {
	for (idx_t col = IC_FORMAT; col <= IC_FRAGMENTS; ++col) {
		if (col != IC_DETAIL) {
			row[col] = Value(types[col]);
		}
	}
	row[IC_STATUS] = Value(changed ? "changed" : "error");
	row[IC_ERROR] = Value(FileSystem::IsRemoteFile(file.path)
	                          ? "Remote inventory scan failed; rerun with on_error=error for provider details"
	                          : error.Message());
	row[IC_SCAN_TIME] = Value(LogicalType::TIMESTAMP);
	row[IC_STABLE] = Value(false);
}

static vector<Value> InventoryOne(ClientContext &context, const InventoryBindData &bind, InventoryGlobalState &global,
                                  idx_t index) {
	vector<LogicalType> types;
	vector<string> names;
	InventorySchema(types, names);
	const auto &file = global.files[index];
	auto row = InventoryRow(bind, file, index, types);
	auto &fs = FileSystem::GetFileSystem(context);
	if (FileSystem::IsRemoteFile(file.path)) {
		Value metadata_cache;
		if (context.TryGetCurrentSetting("enable_http_metadata_cache", metadata_cache) &&
		    (metadata_cache.IsNull() || metadata_cache.GetValue<bool>())) {
			throw InvalidInputException(
			    "Remote capture_inventory requires enable_http_metadata_cache=false for fresh metadata validation");
		}
	}
	bool changed = false;
	try {
		if (fs.IsPipe(file.path)) {
			throw InvalidInputException("Inventory does not support named pipes");
		}
		auto probe = fs.OpenFile(file, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
		if (!probe->CanSeek() || probe->IsPipe()) {
			throw InvalidInputException("Inventory requires seekable capture files");
		}
		auto identity = ReadCaptureIdentity(fs, *probe);
		InventoryIdentityValues(row, identity);
		if (ReuseInventorySummary(bind, global, index, identity, row)) {
			return row;
		}
		probe.reset();
		ScanInventory(context, bind, global, index, identity, row, changed);
	} catch (const packetquapture::AssertionFailure &) {
		throw;
	} catch (const std::exception &exception) {
		ErrorData error(exception);
		const auto type = error.Type();
		if (!bind.report || type == ExceptionType::INTERRUPT || type == ExceptionType::OUT_OF_MEMORY ||
		    type == ExceptionType::INTERNAL || type == ExceptionType::FATAL) {
			throw;
		}
		ReportInventoryError(bind, file, types, error, changed, row);
	}
	return row;
}
static void InventoryScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &bind = input.bind_data->Cast<InventoryBindData>();
	auto &global = input.global_state->Cast<InventoryGlobalState>();
	auto &local = input.local_state->Cast<InventoryLocalState>();
	if (!local.initialized) {
		local.initialized = true;
		if (!global.files.empty()) {
			local.reservation = global.Admit();
		}
	}
	if (!local.reservation) {
		return;
	}
	idx_t index;
	if (!global.scheduler.Claim(index)) {
		local.reservation.reset();
		return;
	}
	if (context.IsInterrupted()) {
		throw InterruptException();
	}
	auto row = InventoryOne(context, bind, global, index);
	PQ_ASSERT(row.size() == IC_COUNT);
	PQ_ASSERT(global.columns.size() == output.ColumnCount());
	for (idx_t c = 0; c < global.columns.size(); ++c) {
		PQ_ASSERT(global.columns[c] < IC_COUNT);
		output.data[c].SetValue(0, row[global.columns[c]]);
	}
	output.SetCardinality(1);
	global.Drained();
}

void RegisterInventoryReader(ExtensionLoader &loader) {
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption("packetquapture_inventory_memory_mb",
	                        "Query-wide inventory-worker budget in MiB, capped at half memory_limit",
	                        LogicalType::UBIGINT, Value::UBIGINT(128));
	TableFunction inventory("capture_inventory", {LogicalType::VARCHAR}, InventoryScan, InventoryBind, InventoryInit,
	                        InventoryInitLocal);
	inventory.projection_pushdown = true;
	inventory.table_scan_progress = CaptureScanProgress;
	for (const auto *option : {"detail", "on_error", "previous_catalog", "catalog_validation", "compression"}) {
		inventory.named_parameters[option] = LogicalType::VARCHAR;
	}
	loader.RegisterFunction(MultiFileReader::CreateFunctionSet(inventory));
}

} // namespace duckdb
