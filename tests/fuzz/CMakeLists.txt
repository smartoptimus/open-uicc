# SPDX-License-Identifier: CC-BY-SA-4.0

# libFuzzer targets, with -DCONFIG_BUILD_FUZZERS=y and clang (README.md).
# ctest replays the seed corpus (made from tests/scripts) with -runs=0;
# searching is done by hand with -max_total_time.

find_package(Python3 REQUIRED COMPONENTS Interpreter)

set(corpus ${CMAKE_CURRENT_BINARY_DIR}/corpus)
file(GLOB scripts ${PROJECT_SOURCE_DIR}/tests/scripts/*.apdu)
add_custom_command(
	OUTPUT ${corpus}/.stamp
	COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/gen_corpus.py --scripts
		${PROJECT_SOURCE_DIR}/tests/scripts --out ${corpus}
	COMMAND ${CMAKE_COMMAND} -E touch ${corpus}/.stamp
	DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/gen_corpus.py ${scripts}
	COMMENT "Seed corpus from the APDU scripts"
	VERBATIM)
add_custom_target(fuzz_corpus DEPENDS ${corpus}/.stamp)

function(ss_fuzz_target name source seeds)
	add_executable(${name} ${source})
	target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/include)
	target_compile_options(${name} PRIVATE -fsanitize=fuzzer)
	target_link_options(${name} PRIVATE -fsanitize=fuzzer)
	add_dependencies(${name} fuzz_corpus)
	add_test(NAME ${name}_corpus COMMAND ${name} ${corpus}/${seeds} -runs=0)
endfunction()

ss_fuzz_target(fuzz_apdu_t0 fuzz_apdu.c apdu)
ss_fuzz_target(fuzz_apdu_app fuzz_apdu.c apdu)
foreach(t fuzz_apdu_t0 fuzz_apdu_app)
	target_link_libraries(${t} PRIVATE uicc milenage crypto storage)
	target_compile_definitions(${t} PRIVATE FUZZ_PROFILE="${PROJECT_SOURCE_DIR}/files")
endforeach()
target_compile_definitions(fuzz_apdu_t0 PRIVATE FUZZ_ENTRY=ss_transact)
target_compile_definitions(fuzz_apdu_app PRIVATE FUZZ_ENTRY=ss_application_apdu_transact)

ss_fuzz_target(fuzz_apdu_parse fuzz_apdu_parse.c apdu)
target_link_libraries(fuzz_apdu_parse PRIVATE uicc)

if(TARGET utils)
	ss_fuzz_target(fuzz_profile fuzz_profile.c profile)
	target_link_libraries(fuzz_profile PRIVATE utils uicc)
endif()
