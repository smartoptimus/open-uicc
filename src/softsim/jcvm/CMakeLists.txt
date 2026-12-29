# SPDX-License-Identifier: CC-BY-SA-4.0

# The Java Card virtual machine and runtime environment
add_library(jcvm STATIC
	jc_api_tables.c
	jc_apdu.c
	jc_cap.c
	jc_cipher.c
	jc_curves.c
	jc_engines.c
	jc_framework.c
	jc_heap.c
	jc_interp.c
	jc_keys.c
	jc_lang.c
	jc_link.c
	jc_native.c
	jc_runtime.c
	jc_service.c
	jc_sign.c
	jc_uicc.c
	jc_toolkit.c
	jc_gp.c
	jc_usim.c
	jc_x.c
	jc_tlv.c
	jc_string.c
	jc_store.c
)

target_include_directories(jcvm
	PUBLIC
		${PROJECT_SOURCE_DIR}/include
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/../
)

target_link_libraries(jcvm PUBLIC uicc crypto storage)
