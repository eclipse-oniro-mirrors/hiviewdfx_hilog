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

#include "seqpacketsocketclient_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "seq_packet_socket_client.h"
#include "socket_fuzzer_util.h"
#include "socket_server.h"

namespace OHOS {
namespace HiviewDFX {
constexpr unsigned int BACKLOG = 1;
constexpr size_t RECV_BUFFER_LEN = 256;

void SeqPacketSocketClientFuzz(FuzzedDataProvider &fdp)
{
    std::string name = ConsumeSocketName(fdp, "fuzz_seqpacket_");
    {
        SocketServer server(name, SOCK_SEQPACKET);
        (void)server.Init();
        (void)server.Listen(BACKLOG);
        SeqPacketSocketClient client(name, fdp.ConsumeIntegral<int>() | SOCK_NONBLOCK);
        if (client.Init() == SeqPacketSocketResult::CREATE_AND_CONNECTED) {
            int peer = server.Accept();
            if (peer >= 0) {
                std::string data = fdp.ConsumeRandomLengthString(MAX_SOCKET_DATA_LEN);
                (void)write(peer, data.c_str(), data.size());
                char buffer[RECV_BUFFER_LEN] = {0};
                (void)client.RecvMsg(buffer, sizeof(buffer));
                close(peer);
            }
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
    OHOS::HiviewDFX::SeqPacketSocketClientFuzz(fdp);
    return 0;
}
