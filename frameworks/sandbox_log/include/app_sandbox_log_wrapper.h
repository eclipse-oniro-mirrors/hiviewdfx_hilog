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

#ifndef HIVIEWDFX_APP_SANDBOX_LOG_WRAPPER_H
#define HIVIEWDFX_APP_SANDBOX_LOG_WRAPPER_H

#include <string>
#include <vector>

namespace OHOS {
namespace HiviewDFX {

int WritePrivateSandboxStr(const std::string& str);
int WriteShareSandboxStr(const std::string& str);
bool FlushPrivateSandboxLog();
bool FlushShareSandboxLog();
bool CleanPrivateSandboxLog();
bool CleanShareSandboxLog();
std::vector<std::string> GetPrivateSandboxLogFile(int seconds);
std::vector<std::string> GetShareSandboxLogFile(int seconds);
void SetPrivateSandboxStatus(bool status);
void SetPublicSandboxStatus(bool status);

} // namespace HiviewDFX
} // namespace OHOS

#endif // HIVIEWDFX_APP_SANDBOX_LOG_WRAPPER_H
