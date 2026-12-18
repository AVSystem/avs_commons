/*
 * Copyright 2026 AVSystem <avsystem@avsystem.com>
 *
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

#include <avsystem/commons/avs_list.h>
#include <avsystem/commons/avs_memory.h>
#include <avsystem/commons/avs_persistence.h>
#include <avsystem/commons/avs_stream.h>
#include <avsystem/commons/avs_stream_membuf.h>
#include <avsystem/commons/avs_unit_test.h>

#include <string.h>

static const char BUFFER[] = "No alarms and no surprises";

typedef struct {
    AVS_LIST(avs_persistence_context_t) contexts;
    avs_stream_t *stream;
} persistence_test_env_t;

typedef enum { CONTEXT_STORE = 0, CONTEXT_RESTORE } persistence_context_type_t;

typedef avs_persistence_context_t
persistence_context_constructor_t(avs_stream_t *);

#define SCOPED_PERSISTENCE_TEST_ENV(Name)                      \
    __attribute__((__cleanup__(persistence_test_env_destroy))) \
            persistence_test_env_t *Name = persistence_test_env_create()

static persistence_test_env_t *persistence_test_env_create(void) {
    persistence_test_env_t *env =
            (persistence_test_env_t *) avs_calloc(1, sizeof(*env));
    AVS_UNIT_ASSERT_NOT_NULL(env);
    env->stream = avs_stream_membuf_create();
    AVS_UNIT_ASSERT_NOT_NULL(env->stream);
    return env;
}

static void persistence_test_env_destroy(persistence_test_env_t **env) {
    AVS_LIST_CLEAR(&(*env)->contexts);
    bool message_finished;
    AVS_UNIT_ASSERT_SUCCESS(avs_stream_read((*env)->stream, &(size_t[]){ 0 }[0],
                                            &message_finished, NULL, 0));
    AVS_UNIT_ASSERT_TRUE(message_finished);
    AVS_UNIT_ASSERT_SUCCESS(avs_stream_cleanup(&(*env)->stream));
    avs_free(*env);
}

static avs_persistence_context_t *
persistence_create_context(persistence_test_env_t *env,
                           persistence_context_type_t type) {
    static persistence_context_constructor_t *constructors[] = {
        [CONTEXT_STORE] = avs_persistence_store_context_create,
        [CONTEXT_RESTORE] = avs_persistence_restore_context_create
    };

    avs_persistence_context_t *ctx =
            AVS_LIST_INSERT_NEW(avs_persistence_context_t, &env->contexts);
    *ctx = constructors[type](env->stream);
    return ctx;
}

AVS_UNIT_TEST(persistence, bytes_store_restore) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    uint32_t buffer_size = sizeof(BUFFER);
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(store_ctx, &buffer_size));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_bytes(
            store_ctx, (uint8_t *) (intptr_t) BUFFER, buffer_size));
    uint32_t checksum_after_writes = avs_persistence_get_checksum(store_ctx);

    uint8_t result[128];
    uint32_t result_size;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(restore_ctx, &result_size));
    AVS_UNIT_ASSERT_EQUAL(result_size, buffer_size);

    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_bytes(restore_ctx, result, result_size));
    AVS_UNIT_ASSERT_EQUAL_BYTES_SIZED(result, BUFFER, buffer_size);

    AVS_UNIT_ASSERT_EQUAL(checksum_after_writes,
                          avs_persistence_get_checksum(restore_ctx));
}

AVS_UNIT_TEST(persistence, bytes_restore_too_much) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    uint32_t buffer_size = sizeof(BUFFER);
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(store_ctx, &buffer_size));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_bytes(
            store_ctx, (uint8_t *) (intptr_t) BUFFER, buffer_size));

    uint8_t result[128];
    uint32_t result_size;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(restore_ctx, &result_size));
    AVS_UNIT_ASSERT_EQUAL(result_size, buffer_size);

    AVS_UNIT_ASSERT_FAILED(
            avs_persistence_bytes(restore_ctx, result, result_size + 1));
}

AVS_UNIT_TEST(persistence, magic) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    char MAGIC[] = { 'M', '\0', 'A', '\0', 'G', '\0', 'I', '\0', 'C' };

    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_magic(store_ctx, MAGIC, sizeof(MAGIC)));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_magic(restore_ctx, MAGIC, sizeof(MAGIC)));

    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_magic(store_ctx, MAGIC, sizeof(MAGIC)));
    MAGIC[1] = 'm';
    AVS_UNIT_ASSERT_FAILED(
            avs_persistence_magic(restore_ctx, MAGIC, sizeof(MAGIC)));
}

AVS_UNIT_TEST(persistence, version) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    static uint8_t SUPPORTED[] = { 0, 1, 3, 42 };

    uint8_t version = 0;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_version(
            store_ctx, &version, SUPPORTED, AVS_ARRAY_SIZE(SUPPORTED)));
    --version;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_version(
            restore_ctx, &version, SUPPORTED, AVS_ARRAY_SIZE(SUPPORTED)));
    AVS_UNIT_ASSERT_EQUAL(version, 0);

    version = 5;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_version(
            store_ctx, &version, SUPPORTED, AVS_ARRAY_SIZE(SUPPORTED)));
    --version;
    AVS_UNIT_ASSERT_FAILED(avs_persistence_version(
            restore_ctx, &version, SUPPORTED, AVS_ARRAY_SIZE(SUPPORTED)));

    version = 42;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_version(
            store_ctx, &version, SUPPORTED, AVS_ARRAY_SIZE(SUPPORTED)));
    --version;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_version(
            restore_ctx, &version, SUPPORTED, AVS_ARRAY_SIZE(SUPPORTED)));
    AVS_UNIT_ASSERT_EQUAL(version, 42);
}

static avs_error_t persistence_list_element_handler(
        avs_persistence_context_t *ctx, void *element, void *user_data) {
    AVS_UNIT_ASSERT_NULL(user_data);
    return avs_persistence_i32(ctx, (int32_t *) element);
}

static int
int32_comparator(const void *a_, const void *b_, size_t element_size) {
    (void) element_size;
    const int32_t *a = (const int32_t *) a_;
    const int32_t *b = (const int32_t *) b_;
    return *a - *b;
}

AVS_UNIT_TEST(persistence, list_store_restore) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    const int32_t integer_array[] = { 12, 34, 56 };
    AVS_LIST(int32_t) integer_list = NULL;
    for (size_t i = 0; i < AVS_ARRAY_SIZE(integer_array); i++) {
        int32_t *new_element = AVS_LIST_APPEND_NEW(int32_t, &integer_list);
        AVS_UNIT_ASSERT_NOT_NULL(new_element);
        *new_element = integer_array[i];
    }
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_list(
            store_ctx, (AVS_LIST(void) *) &integer_list, sizeof(*integer_list),
            persistence_list_element_handler, NULL, NULL));

    AVS_LIST(int32_t) restored_integer_list = NULL;
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_list(
            restore_ctx, (AVS_LIST(void) *) &restored_integer_list,
            sizeof(*restored_integer_list), persistence_list_element_handler,
            NULL, NULL));
    AVS_UNIT_ASSERT_EQUAL_LIST(integer_list, restored_integer_list,
                               sizeof(int32_t), int32_comparator);

    AVS_LIST_CLEAR(&integer_list);
    AVS_LIST_CLEAR(&restored_integer_list);
}

AVS_UNIT_TEST(persistence, restore_from_nonempty_list) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    const int32_t integer_array[] = { 12, 34, 56 };
    AVS_LIST(int32_t) integer_list = NULL;
    for (size_t i = 0; i < AVS_ARRAY_SIZE(integer_array); i++) {
        int32_t *new_element = AVS_LIST_APPEND_NEW(int32_t, &integer_list);
        AVS_UNIT_ASSERT_NOT_NULL(new_element);
        *new_element = integer_array[i];
    }
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_list(
            store_ctx, (AVS_LIST(void) *) &integer_list, sizeof(*integer_list),
            persistence_list_element_handler, NULL, NULL));

    // Try to restore to the same, non-empty list
    AVS_UNIT_ASSERT_FAILED(
            avs_persistence_list(restore_ctx, (AVS_LIST(void) *) &integer_list,
                                 sizeof(*integer_list),
                                 persistence_list_element_handler, NULL, NULL));

    // Restore again to the empty list
    AVS_LIST_CLEAR(&integer_list);
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_list(restore_ctx, (AVS_LIST(void) *) &integer_list,
                                 sizeof(*integer_list),
                                 persistence_list_element_handler, NULL, NULL));

    AVS_LIST_CLEAR(&integer_list);
}

AVS_UNIT_TEST(persistence, checksum_known_value) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    // CRC-32 of 00 00 00 1B followed by the 27 bytes of BUFFER (including
    // '\0').
    const uint32_t expected_crc32 = UINT32_C(0x8BF85271);

    uint32_t buffer_size = sizeof(BUFFER);
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(store_ctx, &buffer_size));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_bytes(
            store_ctx, (uint8_t *) (intptr_t) BUFFER, buffer_size));
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(store_ctx),
                          expected_crc32);

    // Drain the shared stream, as required by persistence_test_env_destroy().
    uint32_t restored_size = 0;
    uint8_t restored_buffer[sizeof(BUFFER)];
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(restore_ctx, &restored_size));
    AVS_UNIT_ASSERT_EQUAL(restored_size, buffer_size);
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_bytes(restore_ctx, restored_buffer, restored_size));
    AVS_UNIT_ASSERT_EQUAL_BYTES_SIZED(restored_buffer, BUFFER, buffer_size);

    // verified that restored value is also correct
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(restore_ctx),
                          expected_crc32);
}

AVS_UNIT_TEST(persistence, checksum_all_types_fixed_crc) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    // CRC-32/ISO-HDLC of all 102 serialized bytes in this test.
    // Integer and length fields are big-endian; floating-point fields use
    // their IEEE-754 encodings. This is independent of the runtime CRC.
    const uint32_t expected_crc32 = UINT32_C(0x69F337D2);

    uint8_t u8 = 0xA5;
    uint16_t u16 = 0x1234;
    uint32_t u32 = 0x12345678;
    uint64_t u64 = UINT64_C(0x0102030405060708);
    int8_t i8 = -12;
    int16_t i16 = -1234;
    int32_t i32 = -12345678;
    int64_t i64 = -INT64_C(1234567890123);
    bool boolean = true;
    float f32 = 1.5f;
    double f64 = -123.25;

    uint8_t raw_bytes[] = { 0x00, 0x12, 0x80, 0xFF };
    uint8_t sized_bytes[] = { 0xDE, 0xAD, 0x00, 0xBE, 0xEF };
    void *sized_data = sized_bytes;
    size_t sized_data_size = sizeof(sized_bytes);
    char text[] = "Persistence checksum";
    char *string = text;
    const char magic[] = { 'A', 'V', '\0', 'S' };
    const uint8_t supported_versions[] = { 1, 3 };
    uint8_t version = 3;

    const int32_t values[] = { 12, 34, 56 };
    AVS_LIST(int32_t) list = NULL;
    for (size_t i = 0; i < AVS_ARRAY_SIZE(values); ++i) {
        int32_t *element = AVS_LIST_APPEND_NEW(int32_t, &list);
        AVS_UNIT_ASSERT_NOT_NULL(element);
        *element = values[i];
    }

    // Store all unconditional primitive and composite persistence types.
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u8(store_ctx, &u8));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u16(store_ctx, &u16));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(store_ctx, &u32));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u64(store_ctx, &u64));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i8(store_ctx, &i8));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i16(store_ctx, &i16));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i32(store_ctx, &i32));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i64(store_ctx, &i64));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_bool(store_ctx, &boolean));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_float(store_ctx, &f32));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_double(store_ctx, &f64));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_bytes(store_ctx, raw_bytes, sizeof(raw_bytes)));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_sized_buffer(store_ctx, &sized_data,
                                                         &sized_data_size));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_string(store_ctx, &string));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_magic(store_ctx, magic, sizeof(magic)));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_version(store_ctx, &version, supported_versions,
                                    AVS_ARRAY_SIZE(supported_versions)));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_list(
            store_ctx, (AVS_LIST(void) *) &list, sizeof(*list),
            persistence_list_element_handler, NULL, NULL));

    uint32_t stored_checksum = avs_persistence_get_checksum(store_ctx);
    AVS_UNIT_ASSERT_EQUAL(stored_checksum, expected_crc32);

    uint8_t restored_u8 = 0;
    uint16_t restored_u16 = 0;
    uint32_t restored_u32 = 0;
    uint64_t restored_u64 = 0;
    int8_t restored_i8 = 0;
    int16_t restored_i16 = 0;
    int32_t restored_i32 = 0;
    int64_t restored_i64 = 0;
    bool restored_boolean = false;
    float restored_f32 = 0.0f;
    double restored_f64 = 0.0;
    uint8_t restored_raw_bytes[sizeof(raw_bytes)];
    void *restored_sized_data = NULL;
    size_t restored_sized_data_size = 0;
    char *restored_string = NULL;
    uint8_t restored_version = 0;
    AVS_LIST(int32_t) restored_list = NULL;

    // Restore the exact same sequence.
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u8(restore_ctx, &restored_u8));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u16(restore_ctx, &restored_u16));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u32(restore_ctx, &restored_u32));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_u64(restore_ctx, &restored_u64));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i8(restore_ctx, &restored_i8));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i16(restore_ctx, &restored_i16));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i32(restore_ctx, &restored_i32));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_i64(restore_ctx, &restored_i64));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_bool(restore_ctx, &restored_boolean));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_float(restore_ctx, &restored_f32));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_double(restore_ctx, &restored_f64));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_bytes(
            restore_ctx, restored_raw_bytes, sizeof(restored_raw_bytes)));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_sized_buffer(
            restore_ctx, &restored_sized_data, &restored_sized_data_size));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_string(restore_ctx, &restored_string));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_magic(restore_ctx, magic, sizeof(magic)));
    AVS_UNIT_ASSERT_SUCCESS(avs_persistence_version(
            restore_ctx, &restored_version, supported_versions,
            AVS_ARRAY_SIZE(supported_versions)));
    AVS_UNIT_ASSERT_SUCCESS(
            avs_persistence_list(restore_ctx, (AVS_LIST(void) *) &restored_list,
                                 sizeof(*restored_list),
                                 persistence_list_element_handler, NULL, NULL));

    // Check values as well as the cumulative checksum.
    AVS_UNIT_ASSERT_EQUAL(restored_u8, u8);
    AVS_UNIT_ASSERT_EQUAL(restored_u16, u16);
    AVS_UNIT_ASSERT_EQUAL(restored_u32, u32);
    AVS_UNIT_ASSERT_EQUAL(restored_u64, u64);
    AVS_UNIT_ASSERT_EQUAL(restored_i8, i8);
    AVS_UNIT_ASSERT_EQUAL(restored_i16, i16);
    AVS_UNIT_ASSERT_EQUAL(restored_i32, i32);
    AVS_UNIT_ASSERT_EQUAL(restored_i64, i64);
    AVS_UNIT_ASSERT_EQUAL(restored_boolean, boolean);
    // 1.5 and -123.25 have exact IEEE-754 representations.
    AVS_UNIT_ASSERT_TRUE(restored_f32 == f32);
    AVS_UNIT_ASSERT_TRUE(restored_f64 == f64);
    AVS_UNIT_ASSERT_EQUAL_BYTES_SIZED(restored_raw_bytes, raw_bytes,
                                      sizeof(raw_bytes));
    AVS_UNIT_ASSERT_EQUAL(restored_sized_data_size, sized_data_size);
    AVS_UNIT_ASSERT_EQUAL_BYTES_SIZED(restored_sized_data, sized_bytes,
                                      sizeof(sized_bytes));
    AVS_UNIT_ASSERT_NOT_NULL(restored_string);
    AVS_UNIT_ASSERT_TRUE(strcmp(restored_string, text) == 0);
    AVS_UNIT_ASSERT_EQUAL(restored_version, version);
    AVS_UNIT_ASSERT_EQUAL_LIST(list, restored_list, sizeof(*list),
                               int32_comparator);
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(restore_ctx),
                          stored_checksum);
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(restore_ctx),
                          expected_crc32);

    AVS_LIST_CLEAR(&list);
    AVS_LIST_CLEAR(&restored_list);
    avs_free(restored_sized_data);
    avs_free(restored_string);
}

static int checksum_tree_comparator(const void *a, const void *b) {
    uint32_t lhs = *(const uint32_t *) a;
    uint32_t rhs = *(const uint32_t *) b;
    return (lhs > rhs) - (lhs < rhs);
}

static avs_error_t checksum_tree_element_handler(avs_persistence_context_t *ctx,
                                                 void *element,
                                                 void *user_ptr) {
    (void) user_ptr;
    return avs_persistence_u32(ctx, (uint32_t *) element);
}

static void checksum_tree_element_cleanup(void *element) {
    // uint32_t elements do not own any additional resources.
    (void) element;
}

static avs_error_t checksum_tree_process(avs_persistence_context_t *ctx,
                                         AVS_RBTREE(uint32_t) tree) {
    return avs_persistence_tree(ctx, (AVS_RBTREE(void)) tree, sizeof(uint32_t),
                                checksum_tree_element_handler, NULL,
                                checksum_tree_element_cleanup);
}

static void checksum_tree_insert(AVS_RBTREE(uint32_t) tree, uint32_t value) {
    AVS_RBTREE_ELEM(uint32_t) element = AVS_RBTREE_ELEM_NEW(uint32_t);
    AVS_UNIT_ASSERT_NOT_NULL(element);
    *element = value;
    AVS_UNIT_ASSERT_TRUE(AVS_RBTREE_INSERT(tree, element) == element);
}

AVS_UNIT_TEST(persistence, checksum_tree_empty) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    AVS_RBTREE(uint32_t) tree =
            AVS_RBTREE_NEW(uint32_t, checksum_tree_comparator);
    AVS_RBTREE(uint32_t) restored_tree =
            AVS_RBTREE_NEW(uint32_t, checksum_tree_comparator);
    AVS_UNIT_ASSERT_NOT_NULL(tree);
    AVS_UNIT_ASSERT_NOT_NULL(restored_tree);

    // An empty tree still serializes the count: 00 00 00 00.
    const uint32_t expected_crc32 = UINT32_C(0x2144DF1C);
    AVS_UNIT_ASSERT_SUCCESS(checksum_tree_process(store_ctx, tree));
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(store_ctx),
                          expected_crc32);

    AVS_UNIT_ASSERT_SUCCESS(checksum_tree_process(restore_ctx, restored_tree));
    AVS_UNIT_ASSERT_EQUAL(AVS_RBTREE_SIZE(restored_tree), 0);
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(restore_ctx),
                          expected_crc32);

    AVS_RBTREE_DELETE(&tree);
    AVS_RBTREE_DELETE(&restored_tree);
}

AVS_UNIT_TEST(persistence, checksum_tree_known_value) {
    SCOPED_PERSISTENCE_TEST_ENV(env);

    avs_persistence_context_t *store_ctx =
            persistence_create_context(env, CONTEXT_STORE);
    avs_persistence_context_t *restore_ctx =
            persistence_create_context(env, CONTEXT_RESTORE);

    AVS_RBTREE(uint32_t) tree =
            AVS_RBTREE_NEW(uint32_t, checksum_tree_comparator);
    AVS_RBTREE(uint32_t) restored_tree =
            AVS_RBTREE_NEW(uint32_t, checksum_tree_comparator);
    AVS_UNIT_ASSERT_NOT_NULL(tree);
    AVS_UNIT_ASSERT_NOT_NULL(restored_tree);

    // Insert in a deliberately different order from the tree traversal.
    const uint32_t values[] = { UINT32_C(0x12345678), UINT32_C(0x00000001),
                                UINT32_C(0x01020304) };
    for (size_t i = 0; i < AVS_ARRAY_SIZE(values); ++i) {
        checksum_tree_insert(tree, values[i]);
    }

    // CRC-32/ISO-HDLC of the serialized bytes:
    //   00 00 00 03  (element count)
    //   00 00 00 01  (first element)
    //   01 02 03 04  (second element)
    //   12 34 56 78  (third element)
    const uint32_t expected_crc32 = UINT32_C(0x05662785);
    AVS_UNIT_ASSERT_SUCCESS(checksum_tree_process(store_ctx, tree));
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(store_ctx),
                          expected_crc32);

    AVS_UNIT_ASSERT_SUCCESS(checksum_tree_process(restore_ctx, restored_tree));
    AVS_UNIT_ASSERT_EQUAL(avs_persistence_get_checksum(restore_ctx),
                          expected_crc32);
    AVS_UNIT_ASSERT_EQUAL(AVS_RBTREE_SIZE(restored_tree),
                          AVS_ARRAY_SIZE(values));

    const uint32_t expected_order[] = { UINT32_C(0x00000001),
                                        UINT32_C(0x01020304),
                                        UINT32_C(0x12345678) };
    AVS_RBTREE_ELEM(uint32_t) element;
    size_t index = 0;
    AVS_RBTREE_FOREACH(element, restored_tree) {
        AVS_UNIT_ASSERT_TRUE(index < AVS_ARRAY_SIZE(expected_order));
        AVS_UNIT_ASSERT_EQUAL(*element, expected_order[index++]);
    }
    AVS_UNIT_ASSERT_EQUAL(index, AVS_ARRAY_SIZE(expected_order));

    AVS_RBTREE_DELETE(&tree);
    AVS_RBTREE_DELETE(&restored_tree);
}
