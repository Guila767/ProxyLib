#include <atomic>
#include <mutex>
#include <condition_variable>
#include <thread>

struct adaptive_lock
{
private:
    std::atomic<bool> owned{false};
    std::mutex wait_m;
    std::condition_variable cv;

    static void cpu_relax()
    {
#if defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))
        _mm_pause();
#elif defined(__x86_64__) || defined(__i386__)
        __builtin_ia32_pause();
#else
        std::this_thread::yield();
#endif
    }

public:
    void lock()
    {
        constexpr int SPIN_TRIES = 200;
        for (int i = 0; i < SPIN_TRIES; ++i)
        {
            bool expected = false;
            if (owned.compare_exchange_weak(expected, true,
                                            std::memory_order_acquire, std::memory_order_relaxed))
            {
                return; // pegou
            }
            cpu_relax();
        }

        std::unique_lock<std::mutex> lk(wait_m);
        for (;;)
        {
            bool expected = false;
            if (owned.compare_exchange_strong(expected, true,
                                              std::memory_order_acquire, std::memory_order_relaxed))
            {
                return;
            }
            cv.wait(lk);
        }
    }

    void unlock()
    {
        owned.store(false, std::memory_order_release);
        cv.notify_one();
    }
};