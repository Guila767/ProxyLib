#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <chrono>
#include <future>

#include <plib/proxy_lib.hpp>

TEST_CASE("Register and invoke proxy callback") 
{
    std::promise<bool> callback_invoked_promise;
    std::future<bool> callback_invoked_future = callback_invoked_promise.get_future();

    auto test_callback = [callback_invoked_promise = std::move(callback_invoked_promise)](const RL_IMAGE&) mutable {
        // Just set a flag to indicate the callback was invoked
        callback_invoked_promise.set_value(true);
    };
    ScopedProxyCallback scoped_callback(std::move(test_callback));

    if (callback_invoked_future.wait_for(std::chrono::seconds(5)) == std::future_status::ready) {
        CHECK(callback_invoked_future.get() == true);
    } else {
        FAIL("Callback was not invoked within the timeout period");
    }
}