#pragma once

namespace duckdb {
class ExtensionLoader;
void RegisterPacketReaders(ExtensionLoader &loader);
} // namespace duckdb
