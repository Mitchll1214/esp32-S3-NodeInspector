# Pure C core: no ESP-IDF dependency on purpose, so it is unit-testable on a host.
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
        "src/vless.c"
        "src/trojan.c"
        "src/cloud.c"
        "src/vmess.c"
        "src/ss.c"
        "src/cache.c"
        "src/collect.c"
        "src/fetch.c"
        "src/l3.c"
        "src/probe.c"
    INCLUDE_DIRS
        "include"
)
