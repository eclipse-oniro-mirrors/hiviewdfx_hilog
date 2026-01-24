/*

Copyright (c) 2026 Huawei Device Co., Ltd.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
#include "hilogprint_fuzzer.h"
#include "hilog/log.h"
#include "hilog/log_cpp.h"

#include <cstddef>
#include <cstdint>
#include <string>

namespace OHOS {
    static constexpr unsigned int DOMAIN = 0xD002D01;
    static constexpr const char* TAG = "HilogPrintFuzz";
    static constexpr int TEST_INT_ARG = 123;
    static constexpr const char* TEST_STR_ARG = "test_arg";

    void DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        if (data == nullptr || size == 0) {
            return;
        }

        // Use the input data as the log content/format string
        // We inject some format specifiers to ensure coverage of vsnprintf branches
        // even if the fuzzer doesn't guess them immediately.
        std::string fuzzString(reinterpret_cast<const char*>(data), size);
        std::string mixedFuzzString = "%{public}s %{private}d %{public}.3f " + fuzzString;
        double doubleArg = (size > 1) ? static_cast<double>(data[1]) : static_cast<double>(size);

        // 1. Cover Core C API with all levels
        LogLevel levels[] = {LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR, LOG_FATAL};
        for (auto level : levels) {
            // Test with purely random string
            (void)HiLogPrint(LOG_CORE, level, DOMAIN, TAG, "%s", fuzzString.c_str());
            // Test with mixed format string to trigger parsing logic
            (void)HiLogPrint(LOG_CORE, level, DOMAIN, TAG, mixedFuzzString.c_str(), 
                TEST_STR_ARG, TEST_INT_ARG, doubleArg);
        }

        // 2. Cover C++ Wrappers
        HiviewDFX::HiLogLabel label = {LOG_CORE, DOMAIN, TAG};
        
        // Similarly, use mixed string to ensure args parsing is hit
        const char* fmt = mixedFuzzString.c_str();
        (void)HiviewDFX::HiLog::Debug(label, fmt, TEST_STR_ARG, TEST_INT_ARG, doubleArg);
        (void)HiviewDFX::HiLog::Info(label, fmt, TEST_STR_ARG, TEST_INT_ARG, doubleArg);
        (void)HiviewDFX::HiLog::Warn(label, fmt, TEST_STR_ARG, TEST_INT_ARG, doubleArg);
        (void)HiviewDFX::HiLog::Error(label, fmt, TEST_STR_ARG, TEST_INT_ARG, doubleArg);
        (void)HiviewDFX::HiLog::Fatal(label, fmt, TEST_STR_ARG, TEST_INT_ARG, doubleArg);

        // 3. Test App type logs separately (LOG_APP) as they might have different flow
        (void)HiLogPrint(LOG_APP, LOG_INFO, DOMAIN, TAG, "%s", fmt);
        
        // 4. Test Init type logs (LOG_INIT)
        (void)HiLogPrint(LOG_INIT, LOG_INFO, DOMAIN, TAG, "%s", fuzzString.c_str());

        // 5. Test kmsg type logs (LOG_KMSG) to potentially hit log_print.cpp logic
        (void)HiLogPrint(LOG_KMSG, LOG_INFO, DOMAIN, TAG, "%s", fuzzString.c_str());
    }
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}

