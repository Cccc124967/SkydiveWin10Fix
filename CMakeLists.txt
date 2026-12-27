cmake_minimum_required(VERSION 3.20)
project(SkydiveWin10Fix VERSION 0.2.0 LANGUAGES CXX)

if(NOT WIN32)
  message(FATAL_ERROR "SkydiveWin10Fix only targets Windows x64.")
endif()

add_executable(SkydiveWin10Fix src/main.cpp)
target_compile_features(SkydiveWin10Fix PRIVATE cxx_std_20)
target_compile_definitions(SkydiveWin10Fix PRIVATE UNICODE _UNICODE)
target_compile_options(SkydiveWin10Fix PRIVATE
  $<$<CXX_COMPILER_ID:MSVC>:/W4 /utf-8 /permissive- /EHsc>
  $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall -Wextra>)
target_link_libraries(SkydiveWin10Fix PRIVATE winhttp bcrypt psapi shell32)

# A standalone executable: no vcruntime DLLs to install on the user's PC.
set_property(TARGET SkydiveWin10Fix PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set_property(TARGET SkydiveWin10Fix PROPERTY MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Release>:Embedded>")

install(TARGETS SkydiveWin10Fix RUNTIME DESTINATION .)
