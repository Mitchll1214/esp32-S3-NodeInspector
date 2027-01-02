# Pure C core + the Rust core's device archive.
#
# Two halves live here:
#   * src/*.c  — the original C implementation and the pieces the device layer
#                already consumes (store codec, source validation, framers).
#                No ESP-IDF dependency on purpose, so it is unit-testable on a
#                host (tools/host_test.sh).
#   * lib/<target>/libproxyinsp_core.a — the Rust core (rust/proxyinsp-core) built
#                as a no_std staticlib. It is the source of truth for proxy
#                parsing, handshakes, check policy, scheduling and the store
#                codec; the C side is being retired in its favour. The archive
#                is committed, so a checkout without the Xtensa toolchain still
#                builds: regenerate it with tools/build_rust_lib.sh (CI does).
#
# Every src/*.c is listed explicitly: a file that exists for a header but is
# never compiled links as "undefined reference" from whichever target first
# calls into it (cache.c alone supplies the store codec, source validation and
# table helpers; l3.c supplies the L3 request/verdict chain).
idf_component_register(
    SRCS
        "src/state_machine.c"
        "src/json.c"
        "src/node.c"
        "src/subparse.c"
        "src/check.c"
        "src/sched.c"
        "src/cloud.c"
        "src/cache.c"
        "src/collect.c"
        "src/fetch.c"
        "src/l3.c"
        "src/probe.c"
        "src/enrich.c"
    INCLUDE_DIRS
        "include"
)

# --- Rust core archive -------------------------------------------------------
#
# One target per ESP-IDF target: the archive is compiled for the Xtensa/RISC-V
# CPU, so it cannot be shared across boards. The path mirrors what
# tools/build_rust_lib.sh writes (firmware/components/proxyinsp_core/lib/<triple>).
if(CONFIG_IDF_TARGET STREQUAL "esp32s3")
    set(PI_RUST_TARGET "xtensa-esp32s3-none-elf")
elseif(CONFIG_IDF_TARGET STREQUAL "esp32")
    set(PI_RUST_TARGET "xtensa-esp32-none-elf")
elseif(CONFIG_IDF_TARGET STREQUAL "esp32c3")
    set(PI_RUST_TARGET "riscv32imc-unknown-none-elf")
else()
    set(PI_RUST_TARGET "")
endif()

set(PI_RUST_LIB_DIR "${CMAKE_CURRENT_LIST_DIR}/lib/${PI_RUST_TARGET}")
set(PI_RUST_LIB "${PI_RUST_LIB_DIR}/libproxyinsp_core.a")

if(PI_RUST_TARGET STREQUAL "" OR NOT EXISTS "${PI_RUST_LIB}")
    message(FATAL_ERROR
        "Rust core archive missing: ${PI_RUST_LIB}\n"
        "Build it with tools/build_rust_lib.sh (target ${PI_RUST_TARGET}). "
        "The archive is committed, so this usually means it was removed or the "
        "target was added without it.")
endif()

# Imported as a static library on the component target so ESP-IDF's linker
# order treats it exactly like any other component archive. The crate has no
# dependencies, so nothing else has to be added.
add_library(proxyinsp_rust STATIC IMPORTED GLOBAL)
set_target_properties(proxyinsp_rust PROPERTIES
    IMPORTED_LOCATION "${PI_RUST_LIB}")
target_link_libraries(${COMPONENT_LIB} INTERFACE proxyinsp_rust)
