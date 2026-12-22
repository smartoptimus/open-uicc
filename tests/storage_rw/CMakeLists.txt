# SPDX-License-Identifier: CC-BY-SA-4.0

# storage.c in both encodings, on the default port to the host file system
foreach(variant hex compact)
	ss_add_test(storage_rw_${variant}_test NO_OK LIBS uicc SOURCES
		${PROJECT_SOURCE_DIR}/src/softsim/storage.c
		${PROJECT_SOURCE_DIR}/src/softsim/fs.c
	)
	target_include_directories(storage_rw_${variant}_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endforeach()
target_compile_definitions(storage_rw_compact_test PRIVATE CONFIG_COMPACT_STORAGE)
