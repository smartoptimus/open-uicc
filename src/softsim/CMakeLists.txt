# SPDX-License-Identifier: CC-BY-SA-4.0

add_subdirectory(crypto)
add_subdirectory(milenage)
add_subdirectory(uicc)
if(NOT CONFIG_DISABLE_JCVM)
  add_subdirectory(jcvm)
endif()

# storage.c stores hex text, or raw bytes with CONFIG_COMPACT_STORAGE
set(storage_sources storage.c)
# Default POSIX port of the file functions (weak, replaceable)
if(NOT CONFIG_NO_DEFAULT_IMPL)
  list(APPEND storage_sources fs.c)
endif()

# Default random source (ss_utils_random(), crypto.h) of host builds
if(NOT CONFIG_NO_DEFAULT_IMPL)
  list(APPEND storage_sources random.c)
endif()

add_library(storage STATIC ${storage_sources})
if(NOT CONFIG_NO_DEFAULT_IMPL)
  # storage.c then references fs.c, so the linker takes it from the archive
  # (the port functions are only weak references)
  target_compile_definitions(storage PRIVATE SS_DEFAULT_FILE_PORT)
endif()

target_include_directories(storage PUBLIC ${PROJECT_SOURCE_DIR}/include)

if(NOT CONFIG_BUILD_LIB_ONLY)
  add_executable(softsim main.c)
  target_link_libraries(softsim uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
  if(NOT CONFIG_DISABLE_JCVM)
    target_link_libraries(softsim jcvm)
    target_compile_definitions(softsim PRIVATE HAVE_JCVM)
  endif()
  # with external keys the program takes the default loader (the key file
  # holds the key itself), unless utils brings it already
  if(CONFIG_EXTERNAL_KEY_LOAD AND NOT CONFIG_USE_UTILS)
    target_sources(softsim PRIVATE ${PROJECT_SOURCE_DIR}/utils/ss_crypto_extension.c)
  endif()
endif()
