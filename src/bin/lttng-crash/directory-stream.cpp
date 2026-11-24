/*
 * SPDX-FileCopyrightText: 2026 Jérémie Galarneau <jeremie.galarneau@efficios.com>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 */

#include "directory-stream.hpp"

#include <common/error.hpp>
#include <common/exception.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace lc = lttng::crash;

namespace {
lc::entry_type entry_type_from_mode(const mode_t mode) noexcept
{
	if (S_ISDIR(mode)) {
		return lc::entry_type::DIRECTORY;
	} else if (S_ISREG(mode)) {
		return lc::entry_type::REGULAR_FILE;
	}

	return lc::entry_type::OTHER;
}

lc::details::dir_stream open_dir_stream(const lttng_directory_handle& directory)
{
	/* A directory stream owns the position of its descriptor, hence a new one. */
	const auto fd = lttng_directory_handle_open_file(
		&directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
	if (fd < 0) {
		LTTNG_THROW_POSIX("Failed to open the directory");
	}

	lc::details::dir_stream stream(fdopendir(fd));
	if (!stream) {
		const auto fdopendir_errno = errno;

		(void) close(fd);
		LTTNG_THROW_POSIX_WITH_ERRNO("Failed to open a directory stream", fdopendir_errno);
	}

	return stream;
}
} /* namespace */

void lc::details::close_dir_stream(DIR *const dir) noexcept
{
	if (closedir(dir)) {
		PERROR("Failed to close a directory stream");
	}
}

lc::directory_stream::iterator::iterator(directory_stream& stream) : _stream(&stream)
{
	++*this;
}

lc::directory_stream::iterator& lc::directory_stream::iterator::operator++()
{
	auto next_entry = _stream->_next_entry();

	if (next_entry) {
		_entry = std::move(*next_entry);
	} else {
		_stream = nullptr;
	}

	return *this;
}

lc::directory_stream::directory_stream(const lttng_directory_handle& directory,
				       stat_error_handler on_stat_error) :
	_directory(directory),
	_on_stat_error(std::move(on_stat_error)),
	_stream(open_dir_stream(directory))
{
}

nonstd::optional<lc::directory_entry> lc::directory_stream::_next_entry()
{
	for (;;) {
		/* readdir() returns `nullptr` both at the end and on error. */
		errno = 0;
		const auto *const entry = readdir(_stream.get());
		if (!entry) {
			if (errno != 0) {
				LTTNG_THROW_POSIX("Failed to read the directory");
			}

			return nonstd::nullopt;
		}

		const lttng::c_string_view entry_name(entry->d_name);

		if (entry_name == "." || entry_name == "..") {
			continue;
		}

		struct stat entry_stat;

		if (fstatat(lttng_directory_handle_get_dirfd(&_directory),
			    entry_name.data(),
			    &entry_stat,
			    0)) {
			/* Building the message can clobber `errno`. */
			const auto fstatat_errno = errno;

			_on_stat_error(_directory,
				       entry_name,
				       lttng::posix_error("Failed to stat the directory entry",
							  fstatat_errno,
							  LTTNG_SOURCE_LOCATION()));
			continue;
		}

		return directory_entry{ entry_name.data(),
					entry_type_from_mode(entry_stat.st_mode),
					{ entry_stat.st_dev, entry_stat.st_ino } };
	}
}
