#pragma once

#include <windows.h>

FARPROC WINAPI GetFunctionPointer(HMODULE DLLHandle, char * functionName);