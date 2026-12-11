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

#ifndef HIVIEWDFX_PAGE_SWITCH_LOGGER_H
#define HIVIEWDFX_PAGE_SWITCH_LOGGER_H

#include <mutex>
#include <vector>

#include "async_log_worker.h"
#include "page_switch_log.h"
#include "page_switch_log_file_manager.h"

namespace OHOS {
namespace HiviewDFX {

class PageSwitchLogger : public AsyncLogWorker {
public:
    PageSwitchLogger(const PageSwitchLogger&) = delete;
    PageSwitchLogger& operator=(const PageSwitchLogger&) = delete;
    static PageSwitchLogger& GetInstance();
    int WriteLog(const char* fmt, va_list args);
    int WriteLog(const std::string& str);
    void SetStatus(bool status);
    bool RegisterCallback(OnPageSwitchLogStatusChanged callback);
    void UnregisterCallback(OnPageSwitchLogStatusChanged callback);
    int CreateSnapshot(uint64_t eventTime, bool enablePackAll, std::string& snapshots);
    bool FlushLog();
private:
    PageSwitchLogger();
    ~PageSwitchLogger();
    void WriteLogToBuffer(const std::string& str) override;
    int DoWriteLog(const char* msg, size_t msgLen);
    void NotifyStatusChanged(bool status);
    void InitFileManager();
    bool IsHap();

    bool isHap_{false};
    std::mutex callbackMutex_;
    std::vector<OnPageSwitchLogStatusChanged> callbacks_;
    PageSwitchLogFileManager pageSwitchLogFileManager_;
};

} // namespace HiviewDFX
} // namespace OHOS

#endif // HIVIEWDFX_PAGE_SWITCH_LOGGER_H
