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

#include "socketreadwrite_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "socket.h"
#include "socket_fuzzer_util.h"

namespace OHOS {
namespace HiviewDFX {
constexpr size_t READ_BUFFER_LEN = 512;
constexpr unsigned int IOV_COUNT = 2;

void ReadWriteFuzz(FuzzedDataProvider &fdp)
{
    int type = fdp.PickValueInArray(SOCKET_TYPES);
    int fds[2] = { -1, -1 };
    if (socketpair(AF_UNIX, type | SOCK_NONBLOCK, 0, fds) != 0) {
        return;
    }
    Socket writer(type);
    Socket reader(type);
    (void)writer.SetHandler(fds[0]);
    (void)reader.SetHandler(fds[1]);

    std::string data = fdp.ConsumeRandomLengthString(MAX_SOCKET_DATA_LEN);
    (void)writer.Write(data.c_str(), data.size());
    std::string allData = fdp.ConsumeRandomLengthString(MAX_SOCKET_DATA_LEN);
    (void)writer.WriteAll(allData.c_str(), allData.size());
    std::string part1 = fdp.ConsumeRandomLengthString(MAX_SOCKET_DATA_LEN);
    std::string part2 = fdp.ConsumeRandomLengthString(MAX_SOCKET_DATA_LEN);
    iovec vec[IOV_COUNT] = { { part1.data(), part1.size() }, { part2.data(), part2.size() } };
    (void)writer.WriteV(vec, IOV_COUNT);

    char buffer[READ_BUFFER_LEN] = {0};
    (void)reader.Recv(buffer, sizeof(buffer), fdp.ConsumeBool() ? MSG_PEEK : 0);
    (void)reader.Read(buffer, sizeof(buffer));
    ReleaseSocket(writer);
    ReleaseSocket(reader);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::ReadWriteFuzz(fdp);
    return 0;
}
