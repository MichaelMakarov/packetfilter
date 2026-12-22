add_library(windivertlib SHARED IMPORTED GLOBAL)
set_target_properties(
    windivertlib  PROPERTIES
    IMPORTED_IMPLIB "${CMAKE_CURRENT_SOURCE_DIR}/x64/WinDivert.lib"
    IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/x64/WinDivert.dll"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
# target_include_directories(windivertlib INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)