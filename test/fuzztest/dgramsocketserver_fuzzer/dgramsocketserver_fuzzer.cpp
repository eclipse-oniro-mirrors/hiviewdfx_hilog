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

#include "dgramsocketserver_fuzzer.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "dgram_socket_server.h"
#include "socket_client.h"
#include "socket_fuzzer_util.h"

namespace OHOS {
namespace HiviewDFX {
constexpr uint16_t MIN_PACKET_LEN = 64;
constexpr uint16_t MAX_PACKET_LEN = 4096;

void DgramSocketServerFuzz(FuzzedDataProvider &fdp)
{
    std::string name = ConsumeSocketName(fdp, "fuzz_dgram_server_");
    uint16_t maxLength = fdp.ConsumeIntegralInRange<uint16_t>(MIN_PACKET_LEN, MAX_PACKET_LEN);
    {
        DgramSocketServer server(name, maxLength);
        (void)server.Init();
        SocketClient client(name, SOCK_DGRAM | SOCK_NONBLOCK);
        (void)client.Create();
        (void)client.Connect();
        std::string packet = fdp.ConsumeRandomLengthString(MAX_PACKET_LEN);
        (void)client.Write(packet.c_str(), packet.size());

        short outEvent = 0;
        (void)server.Poll(POLLIN, outEvent, std::chrono::milliseconds(0));
        if ((static_cast<uint16_t>(outEvent) & POLLIN) != 0) {
            std::vector<char> buffer(maxLength, '\0');
            struct ucred cred = {};
            (void)server.RecvPacket(buffer, fdp.ConsumeBool() ? &cred : nullptr);
        }
        ReleaseSocket(client);
    }
    RemoveSocketFile(name);
}
} // namespace HiviewDFX
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    OHOS::HiviewDFX::DgramSocketServerFuzz(fdp);
    return 0;
}
