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

#include "app_sandbox_log_wrapper.h"

#include "app_logger.h"

namespace OHOS {
namespace HiviewDFX {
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
