# SPDX-License-Identifier: CC-BY-SA-4.0

add_library(milenage
	STATIC
		ss_aka3gpp2.c
		ss_esp.c
		ss_cave.c
		ss_comp128.c
		ss_milenage.c
		ss_milenage_usim.c
		ss_tuak.c
)

target_link_libraries(milenage PUBLIC crypto)

target_include_directories(milenage
	PUBLIC
		${PROJECT_SOURCE_DIR}/include
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/../
)
