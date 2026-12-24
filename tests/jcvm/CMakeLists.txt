# SPDX-License-Identifier: CC-BY-SA-4.0

# shared.script opens channel 1
if(NOT CONFIG_DISABLE_JCVM AND CONFIG_SS_LCHAN_MAX GREATER_EQUAL 2)
	ss_add_test(jcvm_test FILES LIBS jcvm uicc milenage crypto storage)
	target_compile_definitions(jcvm_test PRIVATE JCVM_TEST_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
	if(NOT CONFIG_DISABLE_SUSPEND)
		ss_add_test(jcvm_suspend FILES LIBS jcvm uicc milenage crypto storage)
		target_compile_definitions(jcvm_suspend PRIVATE JCVM_TEST_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
	endif()
endif()
