set(OSF_WRAPPER_SOURCES
    src/wrapper_entry.cpp
    src/dual_appid.cpp
    src/transport_router.cpp
    src/osf_wan_bridge.cpp
    src/interfaces/steam_interfaces.cpp
)

add_library(osf_steam_stub SHARED ${OSF_WRAPPER_SOURCES})

set_target_properties(osf_steam_stub PROPERTIES
    OUTPUT_NAME "osf_steam_stub"
    CXX_VISIBILITY_PRESET default
)

target_include_directories(osf_steam_stub
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

if(WIN32)
    target_link_libraries(osf_steam_stub PRIVATE ws2_32)
endif()

if(MSVC)
    target_compile_options(osf_steam_stub PRIVATE /GS /guard:cf)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        target_link_options(osf_steam_stub PRIVATE /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf)
    else()
        target_link_options(osf_steam_stub PRIVATE /DYNAMICBASE /NXCOMPAT /guard:cf)
    endif()
else()
    target_compile_options(osf_steam_stub PRIVATE
        -fstack-protector-strong
        $<$<CONFIG:Release>:-D_FORTIFY_SOURCE=2>
    )
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(osf_steam_stub PRIVATE -Wl,-z,relro,-z,now)
    endif()
endif()

if(OSF_WITH_GNS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/GameNetworkingSockets/CMakeLists.txt")
    add_subdirectory(third_party/GameNetworkingSockets)
    target_compile_definitions(osf_steam_stub PRIVATE OSF_HAS_GNS=1)
    target_link_libraries(osf_steam_stub PRIVATE GameNetworkingSockets::GameNetworkingSockets)
endif()

if(WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/gbe_fork/sdk/steam/steam_api.h")
    add_executable(smoke_lobby_test tests/smoke_lobby_test.cpp)
    target_include_directories(smoke_lobby_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/gbe_fork/sdk"
    )
endif()

add_executable(auto_invite_scheduler_test tests/auto_invite_scheduler_test.cpp)
target_include_directories(auto_invite_scheduler_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

add_executable(ipv6_endpoint_test tests/ipv6_endpoint_test.cpp)
target_include_directories(ipv6_endpoint_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
if(WIN32)
    target_link_libraries(ipv6_endpoint_test PRIVATE ws2_32)
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(OSF_MBEDTLS_INSTALL "${CMAKE_SOURCE_DIR}/build/gd/mbedtls/install64")
else()
    set(OSF_MBEDTLS_INSTALL "${CMAKE_SOURCE_DIR}/build/gd/mbedtls/install32")
endif()

if(EXISTS "${OSF_MBEDTLS_INSTALL}/include/mbedtls/sha512.h")
    add_executable(bridge_crypto_test tests/bridge_crypto_test.cpp)
    target_include_directories(bridge_crypto_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${OSF_MBEDTLS_INSTALL}/include"
    )
    target_compile_definitions(bridge_crypto_test PRIVATE OSF_HAS_MBEDTLS=1)
    if(MSVC)
        target_compile_options(bridge_crypto_test PRIVATE /GS /guard:cf)
        target_link_libraries(bridge_crypto_test PRIVATE
            "${OSF_MBEDTLS_INSTALL}/lib/mbedtls.lib"
            "${OSF_MBEDTLS_INSTALL}/lib/mbedx509.lib"
            "${OSF_MBEDTLS_INSTALL}/lib/mbedcrypto.lib"
            ws2_32 crypt32 bcrypt
        )
    else()
        target_link_libraries(bridge_crypto_test PRIVATE
            "${OSF_MBEDTLS_INSTALL}/lib/libmbedtls.a"
            "${OSF_MBEDTLS_INSTALL}/lib/libmbedx509.a"
            "${OSF_MBEDTLS_INSTALL}/lib/libmbedcrypto.a"
        )
    endif()
endif()
