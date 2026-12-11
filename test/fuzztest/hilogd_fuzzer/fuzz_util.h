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

#ifndef HILOGD_FUZZ_UTIL_H
#define HILOGD_FUZZ_UTIL_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <type_traits>
#include <vector>

#include "securec.h"

namespace FuzzUtil {

class FuzzDataProvider {
public:
    FuzzDataProvider(const uint8_t* data, size_t size)
        : dataPtr(data), remainingBytes(size) {}

    template <typename T>
    T ConsumeIntegral()
    {
        static_assert(std::is_integral<T>::value, "An integral type is required.");
        T value = 0;
        size_t bytesToConsume = sizeof(T);
        if (bytesToConsume > remainingBytes) {
            bytesToConsume = remainingBytes;
        }
        if (bytesToConsume > 0) {
            if (memcpy_s(&value, sizeof(value), dataPtr, bytesToConsume) != EOK) {
                return 0;
            }
            Advance(bytesToConsume);
        }
        return value;
    }

    template <typename T>
    T ConsumeIntegralInRange(T min, T max)
    {
        static_assert(std::is_integral<T>::value, "An integral type is required.");
        if (min > max) {
            return min;
        }
        T range = max - min;
        T value = ConsumeIntegral<T>();
        if (range == std::numeric_limits<T>::max()) {
            return min + value;
        }
        return min + (value % (range + 1));
    }

    bool ConsumeBool()
    {
        constexpr uint8_t mod = 2;
        return (ConsumeIntegral<uint8_t>() % mod) != 0;
    }

    std::string ConsumeBytesAsString(size_t length)
    {
        size_t bytesToConsume = std::min(length, remainingBytes);
        std::string result(reinterpret_cast<const char*>(dataPtr), bytesToConsume);
        Advance(bytesToConsume);
        return result;
    }

    std::string ConsumeRandomLengthString(size_t maxLength)
    {
        return ConsumeBytesAsString(ConsumeIntegralInRange<size_t>(0, maxLength));
    }

    std::string ConsumeRemainingBytesAsString()
    {
        return ConsumeBytesAsString(remainingBytes);
    }

    template <typename T>
    std::vector<T> ConsumeRemainingBytesAsVector()
    {
        std::vector<T> result;
        size_t numElements = remainingBytes / sizeof(T);
        if (numElements > 0) {
            const T* start = reinterpret_cast<const T*>(dataPtr);
            result.assign(start, start + numElements);
            Advance(numElements * sizeof(T));
        }
        return result;
    }

    size_t GetRemainingBytes() const
    {
        return remainingBytes;
    }

private:
    const uint8_t* dataPtr;
    size_t remainingBytes;

    void Advance(size_t bytes)
    {
        dataPtr += bytes;
        remainingBytes -= bytes;
    }
};

}

#endif // HILOGD_FUZZ_UTIL_H
