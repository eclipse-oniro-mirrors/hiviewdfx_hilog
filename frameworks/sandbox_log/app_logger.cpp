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
#include "app_logger.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <securec.h>
#include <sys/types.h>
#include <unistd.h>

#include "hilog_base/log_base.h"
#include "sandbox_utils.h"

namespace OHOS {
namespace HiviewDFX {
namespace {
const std::string PRIVATE_APP_LOG_DIR = "/data/storage/el2/base/files/hiapplog/";
const std::string PUBLIC_APP_LOG_DIR = "/data/storage/el2/log/hiapplog/";
const std::string LOG_FILE_PREFIX = "hiapplog";
const std::string PRIVATE_APP_PERSIST_FILE = PRIVATE_APP_LOG_DIR + ".persist_sandbox_log_";
const std::string PUBLIC_APP_PERSIST_FILE = PUBLIC_APP_LOG_DIR + ".persist_sandbox_log_";
constexpr int MAX_SANDBOX_LOG_NUM = 50;
constexpr size_t MAX_SANDBOX_LOG_FILE_SIZE = 2 * 1024 * 1024;
constexpr size_t SANDBOX_LOG_MMAP_SIZE = 16 * 1024;
constexpr int ERROR_DISABLED = 50;
}

AppLogger& AppLogger::GetInstancePrivateSandbox()
{
    static AppLogger instance(AppLoggerType::PRIVATE_SANDBOX);
    return instance;
}

AppLogger& AppLogger::GetInstancePublicSandbox()
{
    static AppLogger instance(AppLoggerType::PUBLIC_SANDBOX);
    return instance;
}

AppLogger::AppLogger(AppLoggerType type) : AsyncLogWorker("applog"), type_(type) {}

AppLogger::~AppLogger()
{
    StopWorker();
}

bool AppLogger::InitFileManager()
{
    AppFileConfig config = {
        .logDir = (type_ == AppLoggerType::PRIVATE_SANDBOX) ? PRIVATE_APP_LOG_DIR : PUBLIC_APP_LOG_DIR,
        .persistFile = ((type_ == AppLoggerType::PRIVATE_SANDBOX) ?
            PRIVATE_APP_PERSIST_FILE : PUBLIC_APP_PERSIST_FILE) + std::to_string(getpid()),
        .filePrefix = LOG_FILE_PREFIX,
        .fileSuffix = LOG_FILE_SUFFIX,
        .maxLogNum = MAX_SANDBOX_LOG_NUM,
        .maxLogFileSize = MAX_SANDBOX_LOG_FILE_SIZE,
        .mmapSize = SANDBOX_LOG_MMAP_SIZE
    };
    if (!appLogFileManager_.Initialize(config)) {
        HILOG_BASE_ERROR(LOG_CORE, "Failed to initialize log file manager");
        return false;
    }
    return true;
}

int AppLogger::WriteLog(const std::string& str)
{
    if (!loggable_.load()) {
        HILOG_BASE_ERROR(LOG_CORE, "WriteLogFailed");
        return ERROR_DISABLED;
    }
    size_t writeLen = std::min(str.length(), MAX_LOG_LEN);
    return DoWriteLog(str.c_str(), writeLen);
}

int AppLogger::DoWriteLog(const char* msg, size_t msgLen)
{
    std::string fullMsg;
    fullMsg.reserve(msgLen);
    fullMsg.append(msg, msgLen);
    if (fullMsg.empty() || fullMsg.back() != '\n') {
        fullMsg += '\n';
    }
    AsyncWriteLog(fullMsg);
    return SUCCESS;
}

void AppLogger::WriteLogToBuffer(const std::string& str)
{
    appLogFileManager_.WriteLog(str);
}

void AppLogger::SetStatus(bool status)
{
    std::lock_guard<std::mutex> lock(initMutex_);
    if (!initialized_ && status == true) {
        initialized_ = InitFileManager();
    }
    if (!initialized_) {
        return;
    }
    bool oldStatus = loggable_.exchange(status);
    if (oldStatus != status) {
        HILOG_BASE_INFO(LOG_CORE, "AppLogger status changed to %{public}d", status);
    }
    if (!status && oldStatus) {
        FlushLog();
    }
}

bool AppLogger::FlushLog()
{
    return appLogFileManager_.Flush();
}

bool AppLogger::CleanLog()
{
    return appLogFileManager_.ClearLogFiles();
}

std::vector<std::string> AppLogger::GetLogFile(int seconds)
{
    std::vector<std::string> files;
    appLogFileManager_.GetLogFilesByTime(seconds, files);
    return files;
}
}
}
