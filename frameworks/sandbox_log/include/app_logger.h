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

#ifndef HIVIEWDFX_APP_LOGGER_H
#define HIVIEWDFX_APP_LOGGER_H

#include <vector>

#include "app_log_file_manager.h"
#include "async_log_worker.h"
#include "page_switch_log.h"

namespace OHOS {
namespace HiviewDFX {
enum class AppLoggerType {
    PRIVATE_SANDBOX,
    PUBLIC_SANDBOX
};

class AppLogger : public AsyncLogWorker {
public:
    AppLogger(const AppLogger&) = delete;
    AppLogger& operator=(const AppLogger&) = delete;
    static AppLogger& GetInstancePrivateSandbox();
    static AppLogger& GetInstancePublicSandbox();
    int WriteLog(const std::string& str);
    void SetStatus(bool status);
    bool FlushLog();
    bool CleanLog();
    std::vector<std::string> GetLogFile(int seconds);
private:
    AppLogger(AppLoggerType type);
    ~AppLogger();
    void WriteLogToBuffer(const std::string& str) override;
    int DoWriteLog(const char* msg, size_t msgLen);
    bool InitFileManager();

    AppLogFileManager appLogFileManager_;
    AppLoggerType type_;
};
}
}

#endif // HIVIEWDFX_APP_LOGGER_H
