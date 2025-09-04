#pragma once
#include <concepts>
#include <type_traits>

namespace plib::pe::types 
{
    template <typename U>
    concept HandleLike = std::is_pointer_v<U> ||
                         (std::is_integral_v<U> && !std::same_as<U, bool> && sizeof(U) >= sizeof(void *));

    template<class T>
    concept function_ptr =
        std::is_pointer_v<T> &&
        std::is_function_v<std::remove_pointer_t<T>>;
}