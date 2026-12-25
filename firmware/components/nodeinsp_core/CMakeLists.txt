# Pure C core: no ESP-IDF dependency on purpose, so it is unit-testable on a host.
idf_component_register(
    SRCS
        "src/state_machine.c"
        "src/json.c"
        "src/node.c"
        "src/subparse.c"
        "src/check.c"
        "src/sched.c"
        "src/vless.c"
        "src/trojan.c"
        "src/cloud.c"
        "src/vmess.c"
    INCLUDE_DIRS
        "include"
)
