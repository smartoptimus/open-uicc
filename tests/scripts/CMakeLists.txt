# SPDX-License-Identifier: CC-BY-SA-4.0

# Each APDU script (see docs/card-tests.md) runs with uicc-test on a fresh
# copy of files/, as test script_<name>.
if(NOT TARGET uicc-test)
	return()
endif()
file(GLOB scripts RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/*.apdu)
foreach(script ${scripts})
	get_filename_component(name ${script} NAME_WE)
	set(run "rm -rf script_${name}.run && mkdir script_${name}.run && cd script_${name}.run")
	string(APPEND run " && cp -R '${PROJECT_SOURCE_DIR}/files' .")
	string(APPEND run " && '$<TARGET_FILE:uicc-test>' --card sim:files")
	string(APPEND run " --conf '${PROJECT_SOURCE_DIR}/tests/card/profiles/softsim.conf' --modify --destructive")
	string(APPEND run " --set 'lchans=${SS_CARD_LCHANS}' --set 'features=${SS_CARD_FEATURES}'")
	string(APPEND run " '${CMAKE_CURRENT_SOURCE_DIR}/${script}'")
	add_test(NAME script_${name} COMMAND sh -c "${run}")
endforeach()
