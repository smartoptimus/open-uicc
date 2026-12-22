# SPDX-License-Identifier: CC-BY-SA-4.0

# Only built with SMS (see tests/CMakeLists.txt); needs the AES of the library
if(NOT CONFIG_EXTERNAL_CRYPTO_IMPL AND NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(ota_spi_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
	target_include_directories(ota_spi_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
endif()
