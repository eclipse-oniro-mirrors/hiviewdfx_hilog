/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "page_switch_log.h"

#include <cstdarg>
#include <cstring>

#include "page_switch_logger.h"
#include "app_logger.h"

namespace {
using OHOS::HiviewDFX::PageSwitchLogger;
using OHOS::HiviewDFX::AppLogger;
} // anonymous namespace

int WritePageSwitch(const char* fmt, ...)
{
    if (fmt == nullptr) {
        return -1;
    }
    va_list args;
    va_start(args, fmt);
    int ret = PageSwitchLogger::GetInstance().WriteLog(fmt, args);
    va_end(args);
    return ret;
}

bool RegisterPageSwitchLogStatusCallback(OnPageSwitchLogStatusChanged callback)
{
    return PageSwitchLogger::GetInstance().RegisterCallback(callback);
}

void UnregisterPageSwitchLogStatusCallback(OnPageSwitchLogStatusChanged callback)
{
    PageSwitchLogger::GetInstance().UnregisterCallback(callback);
}

namespace OHOS {
namespace HiviewDFX {
int WritePageSwitchStr(const std::string& str)
{
    return PageSwitchLogger::GetInstance().WriteLog(str);
}

bool IsPageSwitchLoggable()
{
    return PageSwitchLogger::GetInstance().IsLoggable();
}

void SetPageSwitchStatus(bool status)
{
    PageSwitchLogger::GetInstance().SetStatus(status);
}

int CreatePageSwitchSnapshot(uint64_t eventTime, bool enablePackAll, std::string& snapshots)
{
    return PageSwitchLogger::GetInstance().CreateSnapshot(eventTime, enablePackAll, snapshots);
}

bool FlushPageSwitchLog()
{
    return PageSwitchLogger::GetInstance().FlushLog();
}

int WritePrivateSandboxStr(const std::string& str)
{
    return AppLogger::GetInstancePrivateSandbox().WriteLog(str);
}

int WriteShareSandboxStr(const std::string& str)
{
    return AppLogger::GetInstancePublicSandbox().WriteLog(str);
}

bool FlushPrivateSandboxLog()
{
    return AppLogger::GetInstancePrivateSandbox().FlushLog();
}

bool FlushShareSandboxLog()
{
    return AppLogger::GetInstancePublicSandbox().FlushLog();
}

bool CleanPrivateSandboxLog()
{
    return AppLogger::GetInstancePrivateSandbox().CleanLog();
}

bool CleanShareSandboxLog()
{
    return AppLogger::GetInstancePublicSandbox().CleanLog();
}

std::vector<std::string> GetPrivateSandboxLogFile(int seconds)
{
    return AppLogger::GetInstancePrivateSandbox().GetLogFile(seconds);
}

std::vector<std::string> GetShareSandboxLogFile(int seconds)
{
    return AppLogger::GetInstancePublicSandbox().GetLogFile(seconds);
}

void SetPrivateSandboxStatus(bool status)
{
    AppLogger::GetInstancePrivateSandbox().SetStatus(status);
}

void SetPublicSandboxStatus(bool status)
{
    AppLogger::GetInstancePublicSandbox().SetStatus(status);
}
} // namespace HiviewDFX
} // namespace OHOS
