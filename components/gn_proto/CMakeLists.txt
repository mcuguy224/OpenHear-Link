idf_component_register(
    SRCS "gn_crypto.c" "gn_session.c" "gn_port_mbedtls.c"
    INCLUDE_DIRS "include"
    REQUIRES mbedtls esp_hw_support
)
