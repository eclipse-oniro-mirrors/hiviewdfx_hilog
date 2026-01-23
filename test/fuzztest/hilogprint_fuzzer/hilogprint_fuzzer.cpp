/*
 * Copyright (c) 2026 qsort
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

#include "hilogprint_fuzzer.h"
#include "hilog/log.h"
#include "hilog/log_cpp.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace OHOS {
    static const unsigned int DOMAIN = 0xD002D01;
    static const char* TAG = "HilogPrintFuzz";

    void DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        if (data == nullptr || size == 0) {
            return;
        }

        // Use the input data as the log content/format string
        std::string fuzzString(reinterpret_cast<const char*>(data), size);
        const char* fmt = fuzzString.c_str();

        // 1. Cover Core C API with all levels
        // Cycling through levels based on data size allows coverage of different valid/invalid levels
        // without reducing the efficiency of the fuzzer too much.
        LogLevel levels[] = {LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL};
        for (auto level : levels) {
             (void)HiLogPrint(LOG_CORE, level, DOMAIN, TAG, "%s", fmt);
        }

        // 2. Cover C++ Wrappers
        // This exercises the inline wrappers in log_cpp.h which might have slight logic differences
        HiviewDFX::HiLogLabel label = {LOG_CORE, DOMAIN, TAG};
        
        // We pass '42' and 'fmt' as variadic args to ensure argument parsing logic is hit
        // when the fuzzer provides a format string like "%d %s"
        (void)HiviewDFX::HiLog::Debug(label, fmt, 42, "test");
        (void)HiviewDFX::HiLog::Info(label, fmt, 42, "test");
        (void)HiviewDFX::HiLog::Warn(label, fmt, 42, "test");
        (void)HiviewDFX::HiLog::Error(label, fmt, 42, "test");
        (void)HiviewDFX::HiLog::Fatal(label, fmt, 42, "test");

        // 3. Test App type logs separately (LOG_APP) as they might have different flow
        (void)HiLogPrint(LOG_APP, LOG_INFO, DOMAIN, TAG, "%s", fmt);
        
        // 4. Test Init type logs (LOG_INIT)
        // Some systems handle init logs specifically
        (void)HiLogPrint(LOG_INIT, LOG_INFO, DOMAIN, TAG, "%s", fmt);
    }
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}

