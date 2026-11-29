cmake_minimum_required(VERSION 3.21)
project(NetGuardMaster VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core Network Widgets Test)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core Network Widgets Test)

add_compile_options($<$<CXX_COMPILER_ID:MSVC>:/utf-8>)

set(MASTER_CORE_SOURCES
    src/common/Config.h
    src/common/Config.cpp
    src/common/Crypto.h
    src/common/Crypto.cpp
    src/common/Protocol.h
    src/common/Protocol.cpp
    src/master/MasterServer.h
    src/master/MasterServer.cpp
    src/master/MasterWindow.h
    src/master/MasterWindow.cpp
)

add_library(netguard_master_core STATIC ${MASTER_CORE_SOURCES})
target_include_directories(netguard_master_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(netguard_master_core PUBLIC
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    $<$<EQUAL:${QT_VERSION_MAJOR},5>:_WIN32_WINNT=0x0601>
    $<$<EQUAL:${QT_VERSION_MAJOR},5>:WINVER=0x0601>
    $<$<EQUAL:${QT_VERSION_MAJOR},5>:NTDDI_VERSION=0x06010000>
)
target_link_libraries(netguard_master_core PUBLIC
    Qt${QT_VERSION_MAJOR}::Core
    Qt${QT_VERSION_MAJOR}::Network
    Qt${QT_VERSION_MAJOR}::Widgets
    advapi32
)

add_executable(NetGuardMaster WIN32 src/master/master_main.cpp resources.qrc)
target_link_libraries(NetGuardMaster PRIVATE netguard_master_core)

enable_testing()
add_executable(MasterTests tests/MasterTests.cpp resources.qrc)
target_link_libraries(MasterTests PRIVATE netguard_master_core Qt${QT_VERSION_MAJOR}::Test)
add_test(NAME MasterTests COMMAND MasterTests)
