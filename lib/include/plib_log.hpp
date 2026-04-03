#pragma once

#ifndef INI_CONFIG
#define INI_CONFIG "proxy_config.ini"
#endif

typedef int rl_log_level;

void proxy_log_init();
void proxy_set_log_level(rl_log_level level);
void proxy_log(rl_log_level level, const char *fn, int line, const char *fmt, ...);

#define RL_ERR     (rl_log_level)1
#define RL_WARN    (rl_log_level)2
#define RL_INFO    (rl_log_level)3
#define RL_DEBUG   (rl_log_level)4
#define RL_TRACE   (rl_log_level)5

#ifdef PROXY_LOG_ENABLE
    #define LOGE(...) proxy_log(RL_ERR,     __FUNCTION__, __LINE__, __VA_ARGS__)
    #define LOGW(...) proxy_log(RL_WARN,    __FUNCTION__, __LINE__, __VA_ARGS__)
    #define LOGI(...) proxy_log(RL_INFO,    __FUNCTION__, __LINE__, __VA_ARGS__)
    #define LOGD(...) proxy_log(RL_DEBUG,   __FUNCTION__, __LINE__, __VA_ARGS__)
    #define LOGT(...) proxy_log(RL_TRACE,   __FUNCTION__, __LINE__, __VA_ARGS__)
#else
    #define LOGE(...)
    #define LOGW(...)
    #define LOGI(...)
    #define LOGD(...)
    #define LOGT(...)
#endif