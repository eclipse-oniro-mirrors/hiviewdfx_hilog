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

#include "logfilterregex_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "hilog_msg_fuzzer_util.h"
#include "log_buffer.h"

namespace OHOS {
namespace HiviewDFX {
constexpr size_t MAX_FUZZ_REGEX_LEN = 16;
constexpr size_t MAX_WILDCARD_STAR_COUNT = 2;
constexpr char REGEX_CHARS[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 *?[]+.^&";

/* Only use characters that WildcardToRegex turns into a valid regular expression,
 * and limit '*' to avoid catastrophic backtracking of std::regex. */
void ConsumeRegex(FuzzedDataProvider &fdp, char (&regex)[MAX_REGEX_STR_LEN])
{
    size_t len = fdp.ConsumeIntegralInRange<size_t>(1, MAX_FUZZ_REGEX_LEN);
    size_t starCount = 0;
    for (size_t i = 0; i < len; i++) {
        char ch = REGEX_CHARS[fdp.ConsumeIntegralInRange<size_t>(0, sizeof(REGEX_CHARS) - 2)];
        if (ch == '*' && ++starCount > MAX_WILDCARD_STAR_COUNT) {
            ch = '?';
        }
        regex[i] = ch;
    }
    regex[len] = '\0';
}

void RegexFilterFuzz(FuzzedDataProvider &fdp)
{
    HilogBuffer buffer(true);
    InsertFuzzMsgs(fdp, buffer);
    LogFilter filter = MakePassAllFilter();
    ConsumeRegex(fdp, filter.regex);
    QueryAll(buffer, filter);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::RegexFilterFuzz(fdp);
    return 0;
}
