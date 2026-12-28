#ifndef MILVAGO_ARTIFACT_IDENTITY_H
#define MILVAGO_ARTIFACT_IDENTITY_H
#include <stdint.h>
#include <stddef.h>
/* Every closed size below follows from the number of Safari resources: a new
 * extension file changes this line, the name list in safari.c and SAFARI_RESOURCES. */
enum {
    MLV_SAFARI_RESOURCES=34,
    MLV_SAFARI_PAYLOADS=2+MLV_SAFARI_RESOURCES,      /* Info.plist, executable, resources */
    MLV_SAFARI_FILES=MLV_SAFARI_PAYLOADS+1,          /* and the resource seal */
    MLV_SAFARI_NODES=4+MLV_SAFARI_FILES,             /* and four directories */
    MLV_SAFARI_SEAL_NODE=MLV_SAFARI_NODES-1,
    MLV_APPLICATION_NODES=25+MLV_SAFARI_NODES+17,    /* containing app, Safari, provider */
    MLV_APPLICATION_FILES=12+MLV_SAFARI_FILES+9,
    MLV_APPLICATION_PAYLOADS=MLV_APPLICATION_FILES-3, /* without the three seals */
    MLV_DELIVERY_NODES=MLV_APPLICATION_NODES+1,      /* and the stapled ticket */
    MLV_DELIVERY_FILES=MLV_APPLICATION_FILES+1,
    MLV_PROVIDER_NODE=25+MLV_SAFARI_NODES,           /* first provider node, file and payload */
    MLV_PROVIDER_FILE=12+MLV_SAFARI_FILES,
    MLV_PROVIDER_PAYLOAD=11+MLV_SAFARI_PAYLOADS
};
typedef struct {uint32_t stage;char operation[37];} mlv_release_location;
int mlv_release_location_valid(const mlv_release_location *location);
int mlv_release_location_path(const mlv_release_location *location,uint32_t edition,uint32_t role,char *output,size_t capacity);
size_t mlv_release_location_size(void);
typedef struct {
    char team[11],release[24],source[65],binary[65];
    uint32_t edition,profile,count,cpus[2];
    uint64_t bytes;
    uint8_t sha256[32];
} mlv_identity_expected;
typedef struct {
    uint32_t cpu,algorithm,flags;
    uint8_t cdhash[20];
} mlv_identity_slice;
typedef struct {
    uint64_t bytes;
    uint8_t sha256[32];
    uint32_t count;
    mlv_identity_slice slices[2];
} mlv_identity_observation;
typedef struct {uint64_t offset;uint32_t bytes,algorithm,flags,hash_size;} mlv_identity_directory;
typedef struct {uint64_t cms_offset;uint32_t cms_bytes,count;mlv_identity_directory directories[4];} mlv_identity_signature_info;
typedef struct {uint64_t bytes;uint8_t sha256[32];} mlv_identity_build_input;
typedef struct {mlv_identity_expected review,verifier;mlv_identity_build_input info,seal;} mlv_review_expected;
typedef struct {mlv_identity_expected review,verifier;} mlv_installed_review_expected;
size_t mlv_installed_review_expected_size(void);
int mlv_review_installed_tree_open(int root,int fds[8]);
int mlv_review_installed_tree_valid(int root,const int fds[8]);
int32_t mlv_identity_installed_review_open(const mlv_installed_review_expected *expected,void **handle,mlv_identity_observation output[2]);
int32_t mlv_identity_installed_review_check(void *handle);
int32_t mlv_identity_installed_review_revalidate(void *handle,mlv_identity_observation output[2]);
int32_t mlv_identity_installed_review_close(void *handle);
int mlv_review_source_tree_open(int root,int fds[8]);
int mlv_review_source_tree_valid(int root,const int fds[8]);
int mlv_review_delivery_tree_close(int fds[8]);
int mlv_review_staged_tree_valid(int root,const int fds[8]);
int32_t mlv_identity_review_source_open(const mlv_installed_review_expected *expected,void **handle,mlv_identity_observation output[2],mlv_identity_build_input parts[5]);
int32_t mlv_identity_review_source_check(void *handle);
int32_t mlv_identity_review_source_revalidate(void *handle,mlv_identity_observation output[2]);
int32_t mlv_identity_review_source_read(void *handle,uint32_t part,uint64_t offset,uint8_t *bytes,size_t capacity,size_t *read_bytes);
int32_t mlv_identity_review_source_close(void *handle);
size_t mlv_review_source_part_size(void);
typedef struct {mlv_identity_build_input info,review,verifier;} mlv_review_unsigned;
int32_t mlv_identity_inspect_review_build(const char *input_path,const char *signed_path,const mlv_review_expected *expected,const mlv_review_unsigned *input,mlv_identity_observation output[2]);
int mlv_review_unsigned_tree_open(int root,int fds[7]);
int mlv_review_unsigned_tree_valid(int root,const int fds[7]);
int mlv_review_bundle_delta(const int input[3],const int output[3],const mlv_review_unsigned *before,const mlv_review_expected *after);
size_t mlv_review_unsigned_size(void);
typedef struct {mlv_identity_expected provider;mlv_identity_build_input info,pins,profile,seal,locales[4];uint32_t pins_size;uint8_t pins_bytes[8192];} mlv_provider_expected;
typedef struct {mlv_identity_build_input info,executable,pins,locales[4],profile;} mlv_provider_unsigned;
typedef struct {mlv_identity_expected safari;mlv_identity_build_input info,seal,resources[MLV_SAFARI_RESOURCES];uint32_t pins_size;uint8_t pins_bytes[16384];} mlv_safari_expected;
typedef struct {mlv_identity_build_input info,executable,resources[MLV_SAFARI_RESOURCES];} mlv_safari_unsigned;
typedef struct {mlv_identity_expected application;mlv_identity_build_input info,profile,seal,locales[8];mlv_safari_expected safari;mlv_provider_expected provider;uint8_t root_agent_pins[128];} mlv_application_expected;
typedef struct {mlv_identity_build_input info,executable,profile,locales[8];mlv_safari_unsigned safari;mlv_provider_unsigned provider;} mlv_application_unsigned;
/* Operational expectations from a verified complete release, never factory
 * resource captures. Fixed role order: containing app, Safari, Provider. */
typedef struct {mlv_identity_expected roles[3];uint8_t agent_pins[2][20],cdhashes[3][20],selected_agent[20];} mlv_installed_application_expected;
#define MLV_APPLICATION_EXPECTED_BYTES 438U
typedef struct {mlv_installed_application_expected application;uint32_t service_uid,service_gid;uint8_t runtime_sha256[32],release_commitment[32],installation_source[32];} mlv_application_runtime_expected;
/* A bounded operational input codec, not a signature or observation parser. */
int mlv_application_expected_decode(const uint8_t *bytes,size_t length,mlv_application_runtime_expected *output);
size_t mlv_application_runtime_expected_size(void);
int32_t mlv_identity_application_expected_open(uint32_t edition,const char *team,const char *release,uint32_t cpu,void **handle,mlv_application_runtime_expected *output);
int32_t mlv_identity_application_expected_check(void *handle);
/* Borrowed descriptors; strict operational metadata, no observation authority. */
int32_t mlv_application_operational_context_valid(int32_t parent,int32_t runtime,uint32_t edition);
int32_t mlv_application_operational_leaf_valid(int32_t fd,uint32_t index);
int32_t mlv_identity_application_expected_close(void *handle);
typedef struct {uint32_t edition;uint8_t operation[16],boot[16],source[32],release_commitment[32],publication[2][32];} mlv_application_retirement_request;
/* Canonical Root request input only; no active/retirement observation authority. */
int mlv_application_retirement_decode(const uint8_t *bytes,size_t length,mlv_application_retirement_request *output);
size_t mlv_application_retirement_request_size(void);
int32_t mlv_identity_application_retirement_open(uint32_t edition,const char *team,const char *release,uint32_t cpu,void **handle,mlv_application_runtime_expected *output);
int32_t mlv_identity_application_retirement_check(void *handle);
int32_t mlv_identity_application_retirement_close(void *handle);
int mlv_safari_layout_node(uint32_t index,int32_t *parent,const char **name,uint64_t *limit);
int mlv_provider_layout_node(uint32_t index,int32_t *parent,const char **name,uint64_t *limit);
int mlv_application_delivery_node(uint32_t edition,uint32_t index,int32_t *parent,const char **name,uint64_t *limit);
enum { MLV_APPLICATION_LOCATION_SOURCE=1,MLV_APPLICATION_LOCATION_STAGED=2,MLV_APPLICATION_LOCATION_RELEASE=4 };
int32_t mlv_application_delivery_kind(int32_t location);
const char *mlv_application_delivery_root_name(uint32_t edition,int32_t location);
int mlv_application_source_tree_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES]);
int mlv_application_source_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]);
int mlv_application_installed_tree_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES]);
int mlv_application_installed_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]);
int mlv_application_staged_tree_open(int root,uint32_t edition,int fds[MLV_DELIVERY_NODES]);
int mlv_application_staged_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]);
/* Metadata only, for an already retained installed tree during its owned move.
 * It does not admit an activation or reconstruct an interrupted transaction. */
int mlv_application_moving_tree_valid(int root,uint32_t edition,const int fds[MLV_DELIVERY_NODES]);
int mlv_application_activation_markers_absent(int parent);
int mlv_application_delivery_tree_close(int fds[MLV_DELIVERY_NODES]);
size_t mlv_installed_application_expected_size(void);
int mlv_installed_application_expected_valid(const mlv_installed_application_expected *expected);
int32_t mlv_identity_application_source_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3],mlv_identity_build_input parts[MLV_DELIVERY_FILES]);
int32_t mlv_identity_application_installed_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3]);
int32_t mlv_identity_application_staged_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3]);
int32_t mlv_identity_application_replacement_open(const mlv_installed_application_expected *expected,void **handle,mlv_identity_observation output[3]);
int32_t mlv_identity_applications_parent_open(void **handle);
int32_t mlv_identity_applications_parent_check(void *handle);
int32_t mlv_identity_applications_parent_fd(void *handle);
int32_t mlv_identity_applications_parent_close(void *handle);
int32_t mlv_identity_application_delivery_check(void *handle);
int32_t mlv_identity_application_delivery_revalidate(void *handle,mlv_identity_observation output[3]);
int32_t mlv_identity_application_source_read(void *handle,uint32_t part,uint64_t offset,uint8_t *bytes,size_t capacity,size_t *read_bytes);
int32_t mlv_identity_application_delivery_close(void *handle);
int32_t mlv_identity_inspect_application_bundle(const char *path,const mlv_application_expected *expected,mlv_identity_observation output[3]);
int32_t mlv_identity_inspect_application_build(const char *input_path,const char *signed_path,const mlv_application_expected *expected,const mlv_application_unsigned *input,mlv_identity_observation output[3]);
int mlv_application_bundle_delta(const int input[MLV_APPLICATION_PAYLOADS],const int output[MLV_APPLICATION_PAYLOADS],const mlv_application_unsigned *before,const mlv_application_expected *after);
int mlv_application_build_captures(const mlv_application_unsigned *before,const mlv_application_expected *after,mlv_identity_build_input captures[2][MLV_APPLICATION_PAYLOADS]);
int mlv_application_tree_open(int root,uint32_t edition,int app[25],int safari[MLV_SAFARI_NODES],int provider[17]);
int mlv_application_tree_valid(int root,uint32_t edition,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17]);
int mlv_application_unsigned_tree_open(int root,uint32_t edition,int app[25],int safari[MLV_SAFARI_NODES],int provider[17]);
int mlv_application_unsigned_tree_valid(int root,uint32_t edition,const int app[25],const int safari[MLV_SAFARI_NODES],const int provider[17]);
int mlv_application_tree_close(int app[25],int safari[MLV_SAFARI_NODES],int provider[17]);
size_t mlv_application_expected_size(void);
size_t mlv_application_safari_offset(void);
size_t mlv_application_provider_offset(void);
size_t mlv_application_unsigned_size(void);
size_t mlv_application_unsigned_safari_offset(void);
size_t mlv_application_unsigned_provider_offset(void);
int32_t mlv_identity_inspect_safari_build(const char *input_path,const char *signed_path,const mlv_safari_expected *expected,const mlv_safari_unsigned *input,mlv_identity_observation *output);
int mlv_safari_unsigned_tree_open(int root,int fds[MLV_SAFARI_NODES]);
int mlv_safari_unsigned_tree_valid(int root,const int fds[MLV_SAFARI_NODES]);
int mlv_safari_bundle_delta(const int input[MLV_SAFARI_PAYLOADS],const int output[MLV_SAFARI_PAYLOADS],const mlv_safari_unsigned *before,const mlv_safari_expected *after);
size_t mlv_safari_unsigned_size(void);
size_t mlv_safari_unsigned_resources_offset(void);
int32_t mlv_identity_inspect_safari_bundle(const char *path,const mlv_safari_expected *expected,mlv_identity_observation *output);
int mlv_safari_tree_open(int root,int fds[MLV_SAFARI_NODES]);
int mlv_safari_tree_valid(int root,const int fds[MLV_SAFARI_NODES]);
int mlv_safari_tree_close(int fds[MLV_SAFARI_NODES]);
int mlv_safari_entry_matches(int fd,const mlv_identity_expected *expected,const uint8_t *pins,size_t pins_size);
size_t mlv_safari_expected_size(void);
size_t mlv_safari_resources_offset(void);
size_t mlv_safari_pins_offset(void);
int32_t mlv_identity_inspect_provider_build(const char *input_path,const char *signed_path,const mlv_provider_expected *expected,const mlv_provider_unsigned *input,mlv_identity_observation *output);
int mlv_provider_unsigned_tree_open(int root,int fds[17]);
int mlv_provider_unsigned_tree_valid(int root,const int fds[17]);
int mlv_provider_bundle_delta(const int input[8],const int output[8],const mlv_provider_unsigned *before,const mlv_provider_expected *after);
size_t mlv_provider_unsigned_size(void);
size_t mlv_provider_unsigned_locales_offset(void);
int32_t mlv_identity_inspect_provider_bundle(const char *path,const mlv_provider_expected *expected,mlv_identity_observation *output);
int mlv_provider_tree_open(int root,int fds[17]);
int mlv_provider_tree_valid(int root,const int fds[17]);
int mlv_provider_tree_close(int fds[17]);
size_t mlv_provider_expected_size(void);
size_t mlv_provider_locales_offset(void);
size_t mlv_provider_pins_offset(void);
int32_t mlv_identity_inspect_review_bundle(const char *path,const mlv_review_expected *expected,mlv_identity_observation output[2]);
int mlv_review_tree_open(int root,int fds[7]);
int mlv_review_tree_valid(int root,const int fds[7]);
int mlv_review_tree_close(int fds[7]);
int mlv_review_info_matches(int fd,const mlv_identity_expected *expected,const uint8_t *info,size_t bytes);
size_t mlv_review_expected_size(void);
int32_t mlv_identity_inspect(const char *path,const mlv_identity_expected *expected,mlv_identity_observation *output);
int32_t mlv_identity_inspect_installed(const mlv_identity_expected *expected,mlv_identity_observation *output);
int32_t mlv_identity_inspect_binary_source(const mlv_identity_expected *expected,mlv_identity_observation *output);
int32_t mlv_identity_inspect_build(const char *input_path,const char *signed_path,const mlv_identity_expected *expected,const mlv_identity_build_input *input,mlv_identity_observation *output);
int mlv_identity_signing_delta(int input,int output,uint32_t cpu,uint64_t before,uint64_t after);
int mlv_identity_architectures(int fd,const mlv_identity_expected *expected);
int mlv_identity_signature(int fd,const mlv_identity_expected *expected,uint32_t cpu,mlv_identity_signature_info *output);
size_t mlv_identity_expected_size(void);
size_t mlv_identity_expected_bytes_offset(void);
size_t mlv_identity_observation_size(void);
#define MLV_APPLICATION_AGENT_PIN_BYTES 128U
int mlv_application_agent_pin_bytes(const mlv_identity_expected *application,const uint8_t agent[20],uint8_t output[128]);
int mlv_application_agent_pins_match(int fd,const mlv_identity_expected *application,const uint8_t expected[128]);
#endif
