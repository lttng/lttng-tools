/*
 * SPDX-FileCopyrightText: 2026 Jérémie Galarneau <jeremie.galarneau@efficios.com>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 */

#ifndef LTTNG_CRASH_DIRECTORY_STREAM_HPP
#define LTTNG_CRASH_DIRECTORY_STREAM_HPP

#include <common/compat/directory-handle.hpp>
#include <common/exception.hpp>
#include <common/hash-combine.hpp>
#include <common/make-unique-wrapper.hpp>
#include <common/string-utils/c-string-view.hpp>

#include <cstddef>
#include <dirent.h>
#include <functional>
#include <optional>
#include <string>
#include <sys/types.h>

namespace lttng {
namespace crash {

enum class entry_type {
	DIRECTORY,
	REGULAR_FILE,
	OTHER,
};

/* Identifies a file whatever the path which leads to it. */
struct file_identity {
	struct hasher {
		std::size_t operator()(const file_identity& identity) const noexcept
		{
			return identity.hash();
		}
	};

	bool operator==(const file_identity& other) const noexcept
	{
		return device == other.device && inode == other.inode;
	}

	std::size_t hash() const noexcept
	{
		return lttng::utils::hash_combine(std::hash<dev_t>{}(device),
						  std::hash<ino_t>{}(inode));
	}

	dev_t device;
	ino_t inode;
};

struct directory_entry {
	std::string name;
	entry_type type;
	file_identity identity;
};

namespace details {
void close_dir_stream(DIR *dir) noexcept;

using dir_stream = decltype(lttng::make_unique_wrapper<DIR, close_dir_stream>());
} /* namespace details */

/*
 * The stream skips an entry which it can't stat after passing it to the stat
 * error handler.
 */
class directory_stream final {
public:
	using stat_error_handler = std::function<void(const lttng_directory_handle& directory,
						      lttng::c_string_view entry_name,
						      const lttng::posix_error& error)>;

	class iterator final {
		friend class directory_stream;

	public:
		const directory_entry& operator*() const noexcept
		{
			return _entry;
		}

		const directory_entry *operator->() const noexcept
		{
			return &_entry;
		}

		iterator& operator++();

		bool operator==(const iterator& other) const noexcept
		{
			return _stream == other._stream;
		}

		bool operator!=(const iterator& other) const noexcept
		{
			return !(*this == other);
		}

	private:
		iterator() noexcept = default;
		explicit iterator(directory_stream& stream);

		directory_stream *_stream = nullptr;
		directory_entry _entry = {};
	};

	/* Throws `lttng::posix_error` if the directory can't be opened. */
	directory_stream(const lttng_directory_handle& directory, stat_error_handler on_stat_error);

	/* An iterator refers to its stream. */
	directory_stream(const directory_stream&) = delete;
	directory_stream(directory_stream&&) = delete;
	directory_stream& operator=(const directory_stream&) = delete;
	directory_stream& operator=(directory_stream&&) = delete;
	~directory_stream() = default;

	/* Throws `lttng::posix_error` if the directory can't be read. */
	iterator begin()
	{
		return iterator(*this);
	}

	iterator end() noexcept
	{
		return {};
	}

private:
	std::optional<directory_entry> _next_entry();

	const lttng_directory_handle& _directory;
	const stat_error_handler _on_stat_error;
	const details::dir_stream _stream;
};

} /* namespace crash */
} /* namespace lttng */

#endif /* LTTNG_CRASH_DIRECTORY_STREAM_HPP */
