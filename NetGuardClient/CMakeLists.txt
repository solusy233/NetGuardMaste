cmake_minimum_required(VERSION 3.21)
project(NetGuardClient VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core Network Widgets Test)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core Network Widgets Test)

add_compile_options($<$<CXX_COMPILER_ID:MSVC>:/utf-8>)

set(CLIENT_CORE_SOURCES
    src/common/Config.h
    src/common/Config.cpp
    src/common/Crypto.h
    src/common/Crypto.cpp
    src/common/Protocol.h
    src/common/Protocol.cpp
    src/service/ServiceHost.h
    src/service/ServiceHost.cpp
    src/service/NetworkEngine.h
    src/service/NetworkEngine.cpp
    src/service/StateMachine.h
    src/service/StateMachine.cpp
    src/service/TamperGuard.h
    src/service/TamperGuard.cpp
    src/service/DiscoveryClient.h
    src/service/DiscoveryClient.cpp
    src/service/MasterLink.h
    src/service/MasterLink.cpp
    src/service/UiWatchdog.h
    src/service/UiWatchdog.cpp
    src/service/IpcServer.h
    src/service/IpcServer.cpp
    src/service/ServiceRunner.h
    src/service/ServiceRunner.cpp
    src/ui/IpcClient.h
    src/ui/IpcClient.cpp
    src/ui/AdminAuthDialog.h
    src/ui/AdminAuthDialog.cpp
    src/ui/TrayAndWindow.h
    src/ui/TrayAndWindow.cpp
)

add_library(netguard_client_core STATIC ${CLIENT_CORE_SOURCES})
target_include_directories(netguard_client_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(netguard_client_core PUBLIC
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    $<$<EQUAL:${QT_VERSION_MAJOR},5>:_WIN32_WINNT=0x0601>
    $<$<EQUAL:${QT_VERSION_MAJOR},5>:WINVER=0x0601>
    $<$<EQUAL:${QT_VERSION_MAJOR},5>:NTDDI_VERSION=0x06010000>
)
target_link_libraries(netguard_client_core PUBLIC
    Qt${QT_VERSION_MAJOR}::Core
    Qt${QT_VERSION_MAJOR}::Network
    Qt${QT_VERSION_MAJOR}::Widgets
    advapi32
    wtsapi32
    userenv
    iphlpapi
    ws2_32
)

add_executable(NetGuardClient WIN32 src/main.cpp resources.qrc)
target_link_libraries(NetGuardClient PRIVATE netguard_client_core)

enable_testing()
add_executable(ClientTests tests/ClientTests.cpp resources.qrc)
target_link_libraries(ClientTests PRIVATE netguard_client_core Qt${QT_VERSION_MAJOR}::Test)
add_test(NAME ClientTests COMMAND ClientTests)
