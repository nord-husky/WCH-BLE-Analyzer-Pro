#include "wch_ble_analyzer.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    int calls;
    wch_pkt_hdr_t last_header;
    uint8_t last_pdu[64];
    int last_pdu_len;
} callback_state_t;

static int failures = 0;

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,            \
                    #condition);                                               \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static void capture_callback(const wch_pkt_hdr_t *header, const uint8_t *pdu,
                             int pdu_len, void *user_context)
{
    callback_state_t *state = (callback_state_t *)user_context;
    state->calls++;
    state->last_header = *header;
    state->last_pdu_len = pdu_len;
    if (pdu_len > (int)sizeof(state->last_pdu))
        pdu_len = (int)sizeof(state->last_pdu);
    memcpy(state->last_pdu, pdu, (size_t)pdu_len);
}

static void put_u32_le(uint8_t *destination, uint32_t value)
{
    destination[0] = (uint8_t)value;
    destination[1] = (uint8_t)(value >> 8);
    destination[2] = (uint8_t)(value >> 16);
    destination[3] = (uint8_t)(value >> 24);
}

static void make_adv_frame(uint8_t frame[22], uint32_t timestamp)
{
    static const uint8_t address[6] = {6, 5, 4, 3, 2, 1};

    memset(frame, 0, 22);
    frame[0] = 0x55;
    frame[1] = 0x10;
    frame[2] = 18;
    put_u32_le(frame + 4, timestamp);
    frame[8] = 37;
    frame[12] = (uint8_t)-42;
    frame[14] = PKT_ADV_IND;
    frame[15] = 6;
    memcpy(frame + 16, address, sizeof(address));
}

static void test_valid_frame_and_timestamp_wrap(void)
{
    wch_device_t device;
    callback_state_t state;
    uint8_t frame[22];

    memset(&device, 0, sizeof(device));
    memset(&state, 0, sizeof(state));

    make_adv_frame(frame, UINT32_C(0xfffffff0));
    CHECK(wch_decode_buffer(&device, frame, sizeof(frame), capture_callback,
                            &state) == 1);
    CHECK(state.calls == 1);
    CHECK(state.last_header.timestamp_us == UINT64_C(0xfffffff0));
    CHECK(state.last_header.interval_us == 0);
    CHECK(state.last_header.channel_index == 37);
    CHECK(state.last_header.rssi == -42);
    CHECK(state.last_pdu_len == 8);

    make_adv_frame(frame, UINT32_C(0x00000010));
    CHECK(wch_decode_buffer(&device, frame, sizeof(frame), capture_callback,
                            &state) == 1);
    CHECK(state.calls == 2);
    CHECK(state.last_header.timestamp_us == UINT64_C(0x100000010));
    CHECK(state.last_header.interval_us == UINT64_C(0x20));
}

static void test_short_and_truncated_frames(void)
{
    wch_device_t device;
    callback_state_t state;
    uint8_t short_data[] = {0x55, 0x10, 0x00, 0x00};
    uint8_t status[] = {0x55, 0x01, 0x00, 0x00};
    uint8_t truncated[] = {0x55, 0x10, 0x12, 0x00, 0x00};

    memset(&device, 0, sizeof(device));
    memset(&state, 0, sizeof(state));

    CHECK(wch_decode_buffer(&device, short_data, sizeof(short_data),
                            capture_callback, &state) == 0);
    CHECK(wch_decode_buffer(&device, status, sizeof(status), capture_callback,
                            &state) == 0);
    CHECK(device.err_count == 1);
    CHECK(wch_decode_buffer(&device, truncated, sizeof(truncated),
                            capture_callback, &state) == 0);
    CHECK(state.calls == 0);
}

static void test_invalid_inputs_and_junk_frame(void)
{
    wch_device_t device;
    callback_state_t state;
    uint8_t frame[22];

    memset(&device, 0, sizeof(device));
    memset(&state, 0, sizeof(state));
    make_adv_frame(frame, 100);
    frame[9] = 1; /* payload reserved byte p[5] */

    CHECK(wch_decode_buffer(NULL, frame, sizeof(frame), capture_callback,
                            &state) == LIBUSB_ERROR_INVALID_PARAM);
    CHECK(wch_decode_buffer(&device, NULL, 0, capture_callback,
                            &state) == LIBUSB_ERROR_INVALID_PARAM);
    CHECK(wch_decode_buffer(&device, frame, -1, capture_callback,
                            &state) == LIBUSB_ERROR_INVALID_PARAM);
    CHECK(wch_decode_buffer(&device, frame, sizeof(frame), capture_callback,
                            &state) == 0);
    CHECK(state.calls == 0);
}

int main(void)
{
    test_valid_frame_and_timestamp_wrap();
    test_short_and_truncated_frames();
    test_invalid_inputs_and_junk_frame();

    if (failures != 0) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }

    puts("decoder tests passed");
    return 0;
}
