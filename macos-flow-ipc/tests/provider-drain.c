#include "../native/provider-drain.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>

typedef struct {
    MLVProviderDrain drain;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    bool entered, release;
} Race;
static void *callback(void *context) {
    Race *race = context;
    assert(pthread_mutex_lock(&race->lock) == 0);
    assert(mlv_provider_callback_enter(&race->drain));
    race->entered = true;
    assert(pthread_cond_signal(&race->changed) == 0);
    while (!race->release) assert(pthread_cond_wait(&race->changed, &race->lock) == 0);
    mlv_provider_callback_leave(&race->drain);
    assert(pthread_mutex_unlock(&race->lock) == 0);
    return NULL;
}
int main(void) {
    MLVProviderDrain value = {0};
    assert(!mlv_provider_callback_claim(&value));
    assert(mlv_provider_callback_close(&value));
    assert(mlv_provider_callback_claim(&value));
    assert(!mlv_provider_callback_claim(&value));
    assert(!mlv_provider_callback_enter(&value));
    assert(!mlv_provider_callback_close(&value));

    // The stop callback may reach its wait before any metadata callback returns.
    for (unsigned count = 1; count <= 4; count++) {
        value = (MLVProviderDrain){0};
        for (unsigned n = 0; n < count; n++) assert(mlv_provider_callback_enter(&value));
        assert(mlv_provider_callback_close(&value));
        for (unsigned n = 0; n < count; n++) {
            assert(!mlv_provider_callback_claim(&value));
            assert(!mlv_provider_callback_enter(&value));
            mlv_provider_callback_leave(&value);
        }
        assert(mlv_provider_callback_claim(&value));
        assert(!mlv_provider_callback_claim(&value));
    }
    // A callback that returns before stop does not consume the eventual wait.
    value = (MLVProviderDrain){0};
    assert(mlv_provider_callback_enter(&value));
    mlv_provider_callback_leave(&value);
    assert(!mlv_provider_callback_claim(&value));
    assert(mlv_provider_callback_close(&value));
    assert(mlv_provider_callback_claim(&value));

    value = (MLVProviderDrain){0};
    mlv_provider_callback_leave(&value);
    assert(value.fault && !mlv_provider_callback_enter(&value));
    assert(mlv_provider_callback_close(&value));
    assert(!mlv_provider_callback_claim(&value));

    value = (MLVProviderDrain){0};
    for (unsigned n = 0; n < MLV_PROVIDER_CALLBACK_LIMIT; n++) assert(mlv_provider_callback_enter(&value));
    assert(!mlv_provider_callback_enter(&value) && value.fault);
    assert(value.callbacks == MLV_PROVIDER_CALLBACK_LIMIT);
    assert(mlv_provider_callback_close(&value));
    while (value.callbacks) mlv_provider_callback_leave(&value);
    assert(!mlv_provider_callback_claim(&value));

    Race race = {.lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER};
    pthread_t thread;
    assert(pthread_create(&thread, NULL, callback, &race) == 0);
    assert(pthread_mutex_lock(&race.lock) == 0);
    while (!race.entered) assert(pthread_cond_wait(&race.changed, &race.lock) == 0);
    assert(mlv_provider_callback_close(&race.drain));
    assert(!mlv_provider_callback_claim(&race.drain));
    assert(!mlv_provider_callback_enter(&race.drain));
    race.release = true;
    assert(pthread_cond_signal(&race.changed) == 0);
    assert(pthread_mutex_unlock(&race.lock) == 0);
    assert(pthread_join(thread, NULL) == 0);
    assert(mlv_provider_callback_claim(&race.drain));
    assert(!mlv_provider_callback_claim(&race.drain));
    assert(pthread_cond_destroy(&race.changed) == 0);
    assert(pthread_mutex_destroy(&race.lock) == 0);
    puts("PROVIDER_CALLBACK_DRAIN_OK:9");
    return 0;
}
