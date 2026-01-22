#pragma once
#include "pin.H"

#define LOGPATH "C:\\pin35\\"
#define LOGNAME "evasions.log"
#define LOG_BUILD 1

std::string getCurDateAndTime();

#define LOG_AR(fmt, ...) \
	do { \
		if (!LOG_BUILD) break; \
		Logging::logMain("%s "fmt"\n", getCurDateAndTime().c_str(), __VA_ARGS__); \
	} while (0)

class Logging {

public:
	static FILE* mainLog;

	static VOID LOGGING_Init();
	static VOID LOGGING_Shutdown();
	static VOID logMain(const char * fmt, ...);

};