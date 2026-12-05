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

#ifndef HIVIEWDFX_BASE_FILE_MANAGER_H
#define HIVIEWDFX_BASE_FILE_MANAGER_H

#include <cstdint>
#include <mutex>
#include <string>

#include "log_mmap_manager.h"

namespace OHOS {
namespace HiviewDFX {

class BaseFileManager {
public:
    void WriteLog(const std::string& log);
    bool Flush();

protected:
    BaseFileManager() = default;
    virtual ~BaseFileManager() = default;

    static bool CreateDirectory(const std::string& logDir);
    void CloseCurrentFile();
    bool WriteMmapToFd(int fd, LogMmapManager& mmapManager);
    virtual bool FlushMmapToFile() = 0;

    std::mutex mutex_;
    LogMmapManager mmapManager_;
    uint16_t currentFileIndex_ = 1;
    int currentFd_ = -1;
};

} // namespace HiviewDFX
} // namespace OHOS

#endif // HIVIEWDFX_BASE_FILE_MANAGER_H
