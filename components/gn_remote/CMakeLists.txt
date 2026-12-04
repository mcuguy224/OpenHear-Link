idf_component_register(
    SRCS "gn_remote.c" "gn_remote_sim.c" "gn_ble_nimble.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "."
    REQUIRES gn_proto
    PRIV_REQUIRES bt nvs_flash freertos
)
