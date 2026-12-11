CXX      ?= g++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra
SRC       = src/main.cpp src/analyzer.cpp
HDR       = src/analyzer.hpp src/capture_reader.inl

# Default: full build with live capture (needs libpcap-dev)
traffic_analyzer: $(SRC) $(HDR)
	$(CXX) $(CXXFLAGS) -DWITH_LIBPCAP $(SRC) -o $@ -lpcap

# File analysis only, no libpcap required (works on any system with a C++17 compiler)
nolibpcap: $(SRC) $(HDR)
	$(CXX) $(CXXFLAGS) $(SRC) -o traffic_analyzer

# WebAssembly build for the browser demo in docs/ (needs Emscripten)
wasm: src/wasm_api.cpp src/analyzer.cpp $(HDR)
	./web/build.sh

test: traffic_analyzer
	./tests/run_tests.sh ./traffic_analyzer

clean:
	rm -f traffic_analyzer
	rm -rf results

# traffic_analyzer is phony too, so switching between the two builds always recompiles
.PHONY: traffic_analyzer nolibpcap wasm test clean
