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

#include "hilogsnapshot_fuzzer.h"
#include "hilog_snapshot/log_snapshot.h"
#include "securec.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace OHOS {
    void DoSomethingInterestingWithMyAPI(const uint8_t* data, size_t size)
    {
        if (size < sizeof(int) + sizeof(int64_t)) {
            return;
        }

        int lines = 0;
        int64_t time = 0;
        size_t offset = 0;

        if (memcpy_s(&lines, sizeof(int), data + offset, sizeof(int)) != EOK) {
            return;
        }
        offset += sizeof(int);

        // Parse time (int64_t)
        if (memcpy_s(&time, sizeof(int64_t), data + offset, sizeof(int64_t)) != EOK) {
            return;
        }
        memcpy(&time, data + offset, sizeof(int64_t));

        // Call the target function
        (void)HiLogRecordSnapshot(lines, time);
    }
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DoSomethingInterestingWithMyAPI(data, size);
    return 0;
}

