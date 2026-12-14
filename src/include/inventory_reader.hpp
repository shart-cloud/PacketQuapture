#pragma once

#include "capture_bind.hpp"

#include <map>

namespace duckdb {

class ExtensionLoader;

string BindInventoryCatalog(ClientContext &context, const string &name);
vector<idx_t> SelectCatalogFiles(ClientContext &context, const PcapBindData &bind, TableFunctionInitInput &input,
                                 map<string, idx_t> &reasons);
void AddCatalogOptions(TableFunction &function);
void RegisterInventoryReader(ExtensionLoader &loader);

} // namespace duckdb
