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

#include "base_file_manager.h"

#include <filesystem>
#include <unistd.h>

#include "hilog_base/log_base.h"
#include "sandbox_utils.h"

namespace OHOS {
namespace HiviewDFX {

namespace fs = std::filesystem;

bool BaseFileManager::CreateDirectory(const std::string& logDir)
{
    std::error_code ec;
    fs::path dirPath(logDir);
    if (fs::exists(dirPath, ec) && !ec) {
        return true;
    }
    return fs::create_directory(dirPath, ec) && !ec;
}

void BaseFileManager::CloseCurrentFile()
{
    if (currentFd_ == -1) {
        return;
    }
    if (!UnlockAndCloseFd(currentFd_)) {
        HILOG_BASE_ERROR(LOG_CORE, "Unlock fd failed");
    }
    currentFd_ = -1;
}

bool BaseFileManager::WriteMmapToFd(int fd, LogMmapManager& mmapManager)
{
    bool result = false;
    do {
        ssize_t written = write(fd, mmapManager.GetPtr(), mmapManager.GetOffset());
        if (written == -1) {
            HILOG_BASE_ERROR(LOG_CORE, "Failed to write log to file: errno=%{public}d", errno);
            break;
        }
        if (fsync(fd) == -1) {
            HILOG_BASE_ERROR(LOG_CORE, "Failed to fsync log file: errno=%{public}d", errno);
            break;
        }
        result = true;
    } while (false);
    return result;
}

void BaseFileManager::WriteLog(const std::string& log)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (mmapManager_.GetOffset() + log.length() > mmapManager_.GetSize()) {
        FlushMmapToFile();
    }
    mmapManager_.Write(log);
}

bool BaseFileManager::Flush()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (mmapManager_.GetOffset() == 0) {
        return true;
    }
    return FlushMmapToFile();
}
} // namespace HiviewDFX
} // namespace OHOS
