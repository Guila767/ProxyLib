#pragma once
#include <windows.h>
#include <cstdio>
#include <cstdarg>

#ifndef PROXY_LOG_LEVEL
#define PROXY_LOG_LEVEL 3 // INFO
#endif

static inline const char* proxy_lvl_name(int L){
    switch(L){case 1:return "ERR";case 2:return "WRN";case 3:return "INF";case 4:return "DBG";case 5:return "TRC";}
    return "OFF";
}

static inline void proxy_vlog(int level, const char* fn, int line, const char* fmt, va_list ap){
    if (level > PROXY_LOG_LEVEL) return;
    char msg[1024];
    int n = _snprintf_s(msg, sizeof(msg), _TRUNCATE, "[%s] %s:%d: ", proxy_lvl_name(level), fn, line);
    _vsnprintf_s(msg + n, sizeof(msg) - n, _TRUNCATE, fmt, ap);
    OutputDebugStringA(msg);
#ifdef PROXY_LOG_TO_CONSOLE
    fputs(msg, stdout);
    fputc('\n', stdout);
#endif
}

static inline void proxy_log(int level, const char* fn, int line, const char* fmt, ...){
    va_list ap; va_start(ap, fmt); proxy_vlog(level, fn, line, fmt, ap); va_end(ap);
}

#define LOGE(...) proxy_log(1,__FUNCTION__,__LINE__,__VA_ARGS__)
#define LOGW(...) proxy_log(2,__FUNCTION__,__LINE__,__VA_ARGS__)
#define LOGI(...) proxy_log(3,__FUNCTION__,__LINE__,__VA_ARGS__)
#define LOGD(...) proxy_log(4,__FUNCTION__,__LINE__,__VA_ARGS__)
#define LOGT(...) proxy_log(5,__FUNCTION__,__LINE__,__VA_ARGS__)