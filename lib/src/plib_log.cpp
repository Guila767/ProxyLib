#include <windows.h>
#include <cstdio>
#include <cstdarg>
#include <algorithm>
#include <filesystem>
#include <span>

#include <SimpleIni.h>

#include "plib_log.hpp"

static rl_log_level g_log_lvl = 0;
static const char g_log_levels[][4] = {
    "UNK",
    "ERR",
    "WRN",
    "INF",
    "DBG",
    "TRC"};

static inline const char *proxy_lvl_name(rl_log_level L)
{
    if (L > 0 && L < (int)(sizeof(g_log_levels) / sizeof(g_log_levels[0])))
    {
        return g_log_levels[L];
    }
    return g_log_levels[0];
}

static inline void proxy_vlog(rl_log_level level, const char *fn, int line, const char *fmt, va_list ap)
{
    if (!level || level > g_log_lvl)
        return;
    char msg[1024];
    int n = _snprintf_s(msg, sizeof(msg), _TRUNCATE, "[%s] %s:%d: ", proxy_lvl_name(level), fn, line);
    _vsnprintf_s(msg + n, sizeof(msg) - n, _TRUNCATE, fmt, ap);
    OutputDebugStringA(msg);
#ifdef PROXY_LOG_TO_CONSOLE
    fputs(msg, stdout);
    fputc('\n', stdout);
#endif
}

static void CreateIniFile()
{
    char _allowedLvl[sizeof(g_log_levels) + 1]{};
    std::span log_levels = std::span(reinterpret_cast<const char *>(g_log_levels), sizeof(g_log_levels));
    std::copy(log_levels.begin(), log_levels.end(), _allowedLvl);
    std::replace(_allowedLvl, _allowedLvl + sizeof(_allowedLvl), '\0', ',');
    _allowedLvl[sizeof(_allowedLvl) - 1] = '\0'; // Ensure null termination

    constexpr auto comment = "# Allowed values: ";
    std::string levels;
    levels.reserve(sizeof(comment) + sizeof(_allowedLvl) + 1);
    levels = comment;
    levels += _allowedLvl;

    CSimpleIniA ini;
    ini.SetUnicode();
    ini.SetMultiKey(true);
    ini.SetValue("Logging", "Level", "INF", levels.c_str());
    ini.SaveFile(INI_CONFIG);
}

void proxy_log(rl_log_level level, const char *fn, int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    proxy_vlog(level, fn, line, fmt, ap);
    va_end(ap);
}

void proxy_log_init()
{
#ifdef PROXY_LOG_ENABLE
    // proxy_set_log_level(3);
    if (!std::filesystem::exists(INI_CONFIG))
    {
        CreateIniFile();
    }
    CSimpleIniA ini;
    ini.SetUnicode();
    ini.SetMultiKey(true);
    ini.LoadFile(INI_CONFIG);
    const char *lvl = ini.GetValue("Logging", "Level", "INF");
    auto begin = std::begin(g_log_levels);
    rl_log_level level = std::distance(
        begin,
        std::find_if(begin, std::end(g_log_levels), [lvl](const char *l)
                     { return _stricmp(l, lvl) == 0; }));
    proxy_set_log_level(level);
    LOGI("Log level set to %s (%d)", g_log_levels[g_log_lvl], g_log_lvl);
#endif
}

void proxy_set_log_level(rl_log_level level)
{
    if (level < 0 || level >= (int)(sizeof(g_log_levels) / sizeof(g_log_levels[0])))
    {
        level = (rl_log_level)0;
    }
    g_log_lvl = level;
}