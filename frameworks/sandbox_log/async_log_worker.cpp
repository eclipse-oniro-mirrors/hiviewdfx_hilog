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

#include "async_log_worker.h"

#include <pthread.h>

namespace OHOS {
namespace HiviewDFX {

AsyncLogWorker::AsyncLogWorker(const char* threadName) : threadName_(threadName) {}

AsyncLogWorker::~AsyncLogWorker()
{
    StopWorker();
}

void AsyncLogWorker::StopWorker()
{
    {
        std::lock_guard<std::mutex> lock(initMutex_);
        stop_ = true;
    }
    cv_.notify_one();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void AsyncLogWorker::AsyncWriteLog(const std::string& log)
{
    {
        std::lock_guard<std::mutex> lock(initMutex_);
        if (stop_) {
            return;
        }
        if (!worker_.joinable()) {
            worker_ = std::thread(AsyncLogWorker::ProcessQueue, this);
        }
        tasks_.push(log);
    }
    cv_.notify_one();
}

bool AsyncLogWorker::IsLoggable() const
{
    return loggable_.load();
}

void AsyncLogWorker::ProcessQueue(void* arg)
{
    AsyncLogWorker* self = static_cast<AsyncLogWorker*>(arg);
    pthread_setname_np(pthread_self(), self->threadName_);
    while (true) {
        std::string log;
        {
            std::unique_lock<std::mutex> lock(self->initMutex_);
            self->cv_.wait(lock, [self] {
                return !self->tasks_.empty() || self->stop_;
            });
            if (self->stop_ && self->tasks_.empty()) {
                break;
            }
            log = std::move(self->tasks_.front());
            self->tasks_.pop();
        }
        self->WriteLogToBuffer(log);
    }
}
} // namespace HiviewDFX
} // namespace OHOS
