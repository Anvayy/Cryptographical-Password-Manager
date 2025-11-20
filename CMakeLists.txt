cmake_minimum_required(VERSION 3.10)

if(APPLE)
    execute_process(COMMAND xcrun --show-sdk-path OUTPUT_VARIABLE OSX_SDK_PATH OUTPUT_STRIP_TRAILING_WHITESPACE)
    set(CMAKE_OSX_SYSROOT ${OSX_SDK_PATH} CACHE PATH "The macOS SDK path" FORCE)
    include_directories(SYSTEM ${OSX_SDK_PATH}/usr/include/c++/v1)
    message(STATUS "Detected macOS SDK Path: ${OSX_SDK_PATH}")
endif()

project(PasswordManager)

set(CMAKE_CXX_STANDARD 17)

# Find SQLite3
find_package(SQLite3 REQUIRED)

# Find OpenSSL
find_package(OpenSSL REQUIRED)

include_directories(include)

add_executable(password_manager
    src/main.cpp
    src/DatabaseManager.cpp
    src/CryptoManager.cpp
)

target_link_libraries(password_manager
    SQLite::SQLite3
    OpenSSL::Crypto
)
