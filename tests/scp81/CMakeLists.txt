# SPDX-License-Identifier: CC-BY-SA-4.0

# SCP81 comes with OTA and GlobalPlatform (CONFIG_DISABLE_SMS, CONFIG_DISABLE_GP
# drop it); the OTA keys of the profile are key values
if(NOT CONFIG_DISABLE_SMS AND NOT CONFIG_DISABLE_GP AND NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(scp81_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)

	# live: the card's BIP channel on a socket to a server with OpenSSL
	# (live.py; skipped without PSK in Python's ssl module)
	find_package(Python3 COMPONENTS Interpreter)
	if(Python3_FOUND)
		add_executable(scp81_live scp81_live.c)
		target_include_directories(scp81_live PRIVATE ${PROJECT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/include)
		target_link_libraries(scp81_live PRIVATE uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
		target_compile_options(scp81_live PRIVATE -UNDEBUG)
		add_test(NAME scp81_live
			 COMMAND sh -c "rm -rf scp81_live.run && mkdir scp81_live.run && cd scp81_live.run && cp -R '${PROJECT_SOURCE_DIR}/files' . && '${Python3_EXECUTABLE}' -I '${CMAKE_CURRENT_SOURCE_DIR}/live.py' '$<TARGET_FILE:scp81_live>'")
		set_tests_properties(scp81_live PROPERTIES SKIP_RETURN_CODE 77)
	endif()
endif()
