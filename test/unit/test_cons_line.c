// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include <limits.h>
#include <locale.h>
#include "minunit.h"
#if __UNIX__
#include <fcntl.h>
#include <unistd.h>
#endif

// A line of its own console, with a fixed size of the screen
static RzLine *line_setup(void) {
	RzCons *cons = rz_cons_new();
	cons->force_columns = 80;
	cons->force_rows = 23;
	return cons->line;
}

static const char *line_type(RzLine *line, const char *keys) {
	rz_cons_readpush(line->cons, keys, strlen(keys));
	return rz_line_readline(line);
}

static void line_set(RzLine *line, const char *text, int index) {
	strcpy(line->buffer.data, text);
	line->buffer.length = strlen(text);
	line->buffer.index = index;
}

// Run the commands of the vi mode on a text. The HUD runs one command per call.
static void line_vi(RzLine *line, const char *text, int index, const char *keys, int commands) {
	RzLineHud hud = { .activate = 1 };
	line->hud = &hud;
	line_set(line, text, index);
	rz_cons_readpush(line->cons, keys, strlen(keys));
	for (int i = 0; i < commands; i++) {
		hud.vi = 1;
		rz_line_readline(line);
	}
	line->hud = NULL;
}

static char *repeat(char ch, size_t count) {
	char *s = malloc(count + 1);
	memset(s, ch, count);
	s[count] = '\0';
	return s;
}

#define assert_line(line, text, idx, msg) \
	do { \
		mu_assert_streq((line)->buffer.data, text, msg); \
		mu_assert_eq((line)->buffer.length, strlen(text), msg " (length)"); \
		mu_assert_eq((line)->buffer.index, idx, msg " (index)"); \
	} while (0)

static RzLineNSCompletionResult *nocompletion_run(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	return rz_line_ns_completion_result_new(0, 0, NULL);
}

bool test_line_nocompletion(void) {
	RzCons *cons = rz_cons_new();
	RzLine *line = rz_line_new(cons);
	line->ns_completion.run = nocompletion_run;
	strcpy(line->buffer.data, "pd");
	line->buffer.length = strlen("pd");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_streq(line->buffer.data, "pd", "pd is still there");
	mu_assert_eq(line->buffer.length, 2, "length is still 2");
	mu_assert_eq(line->buffer.index, 2, "the user position is still the same");

	rz_cons_free(cons);
	rz_line_free(line);
	mu_end;
}

static RzLineNSCompletionResult *onecompletion_run(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 2, NULL);
	rz_line_ns_completion_result_add(res, "pdf");
	return res;
}

bool test_line_onecompletion(void) {
	RzCons *cons = rz_cons_new();
	RzLine *line = rz_line_new(cons);
	line->ns_completion.run = onecompletion_run;

	strcpy(line->buffer.data, "pd");
	line->buffer.length = strlen("pd");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.length, 4, "length is updated (space included)");
	mu_assert_eq(line->buffer.index, 4, "index after the space");
	mu_assert_streq(line->buffer.data, "pdf ", "pdf has been autocompleted and a space added");

	strcpy(line->buffer.data, "pd fcn");
	line->buffer.length = strlen("pd fcn");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.index, 3, "should leave everythin else intact");
	mu_assert_eq(line->buffer.length, 7, "length is updated");
	mu_assert_streq(line->buffer.data, "pdf fcn", "pdf has been autocompleted and fcn kept intact");

	rz_cons_free(cons);
	rz_line_free(line);
	mu_end;
}

static RzLineNSCompletionResult *multicompletion_run(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 2, NULL);
	rz_line_ns_completion_result_add(res, "pdf");
	rz_line_ns_completion_result_add(res, "pdF");
	rz_line_ns_completion_result_add(res, "pdb");
	rz_line_ns_completion_result_add(res, "pdx");
	return res;
}

static RzLineNSCompletionResult *multicompletion_run2(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	(void)buf;
	(void)prompt_type;
	(void)user;
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 1, NULL);
	rz_line_ns_completion_result_add(res, "pdf");
	rz_line_ns_completion_result_add(res, "pdF");
	rz_line_ns_completion_result_add(res, "pdb");
	rz_line_ns_completion_result_add(res, "pdx");
	return res;
}

bool test_line_multicompletion(void) {
	RzCons *cons = rz_cons_new();
	// Make test reproducible everywhere
	cons->force_columns = 80;
	cons->force_rows = 23;
	RzLine *line = cons->line;
	line->cons = cons;
	line->ns_completion.run = multicompletion_run;

	strcpy(line->buffer.data, "pd");
	line->buffer.length = strlen("pd");
	line->buffer.index = 2;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.length, 2, "length is the same");
	mu_assert_eq(line->buffer.index, 2, "index is the same");
	mu_assert_streq(line->buffer.data, "pd", "pd is the same");

	const char *exp_buf = "> pd\n"
			      "pdf       pdF       pdb       pdx       \n";
	const char *buf = rz_cons_get_buffer(cons);
	mu_assert_notnull(buf, "buf is not null");
	mu_assert_streq(buf, exp_buf, "options are shown correctly");
	rz_cons_reset(cons);

	line->ns_completion.run = multicompletion_run2;
	strcpy(line->buffer.data, "p");
	line->buffer.length = strlen("p");
	line->buffer.index = 1;
	rz_line_autocomplete(line);

	mu_assert_eq(line->buffer.length, 2, "length was updated for 'pd'");
	mu_assert_eq(line->buffer.index, 2, "index is at the end of 'pd'");
	mu_assert_streq(line->buffer.data, "pd", "pd was written because max common prefx");

	exp_buf = "> pd\n"
		  "pdf       pdF       pdb       pdx       \n";
	buf = rz_cons_get_buffer(cons);
	mu_assert_notnull(buf, "buf is not null");
	mu_assert_streq(buf, exp_buf, "options are shown correctly");

	rz_cons_free(cons);
	mu_end;
}

bool test_line_kill_word(void) {
	RzCons *cons = rz_cons_new();
	// Make test reproducible everywhere
	cons->force_columns = 80;
	cons->force_rows = 23;
	RzLine *line = cons->line;
	line->cons = cons;
	line->ns_completion.run = multicompletion_run;

	// write the string, then do ^b two times to move the index to 10, then ^d to delete the word under the cursor
	const char instr[] = "pd 10@ hello\x1b\x62\x1b\x62\x1b\x64\n";
	rz_cons_readpush(cons, instr, sizeof(instr));
	rz_line_readline(line);

	mu_assert_eq(line->buffer.index, 3, "index is after 'pd '");
	mu_assert_streq(line->buffer.data, "pd @ hello", "10 was deleted");

	rz_cons_free(cons);
	mu_end;
}

bool test_line_undo(void) {
	RzCons *cons = rz_cons_new();
	// Make test reproducible everywhere
	cons->force_columns = 80;
	cons->force_rows = 23;
	RzLine *line = cons->line;
	line->cons = cons;

	// write 20 chars and undo once
	char input_concat[] = "01234567890123456789\x1f\n";
	rz_cons_readpush(cons, input_concat, sizeof(input_concat));
	rz_line_readline(line);
	mu_assert_eq(line->buffer.length, 0, "concatenated string should get cleared");
	mu_assert_eq(line->buffer.index, 0, "index is 0");

	// write a string, delete, then undo('\x1f') twice
	char input_undo[] = "0123\x17\x1f\x1f\n";
	rz_cons_readpush(cons, input_undo, sizeof(input_undo));
	rz_line_readline(line);
	mu_assert_eq(line->buffer.index, 0, "index is at 0");
	mu_assert_eq(line->buffer.length, 0, "legth is 0");

	// write a string, undo('\x1f') and redo('\x1b\x3f')
	char input_redo[] = "pDF\x1f\x1b\x3f\n";
	rz_cons_readpush(cons, input_redo, sizeof(input_redo));
	rz_line_readline(line);
	mu_assert_streq(line->buffer.data, "pDF", "redo not working");

	// run completion (example of replacing and continuous operation).
	line->ns_completion.run = onecompletion_run;
	// now "pd" has been confirmed to be completed to "pdf ". undo will turn it to previous state replacing the texts.
	const char input_undo_group[] = "pd\t\x1f\n";
	rz_cons_readpush(cons, input_undo_group, sizeof(input_undo_group));
	rz_line_readline(line);
	mu_assert_streq(line->buffer.data, "pd", "undo group operations not working");

	rz_cons_free(cons);
	mu_end;
}

bool test_line_misc(void) {
	RzCons *cons = rz_cons_new();
	RzLine *line = rz_line_new(cons);
	mu_assert_notnull(line, "Line object should be created");
	rz_line_set_prompt(line, "test> ");
	char *prompt = rz_line_get_prompt(line);
	mu_assert_notnull(prompt, "Prompt should not be null");
	mu_assert_streq_free(prompt, "test> ", "Line prompt check");

	rz_line_clipboard_push(line, "item1");
	mu_assert_eq(rz_list_length(line->kill_ring), 1, "Kill ring size");

	rz_cons_free(cons);
	rz_line_free(line);
	mu_end;
}

bool test_line_ns_completion(void) {
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, 5, ".");
	mu_assert_notnull(res, "Completion result new");

	rz_line_ns_completion_result_add(res, "test1");
	rz_line_ns_completion_result_add(res, "test2");
	rz_line_ns_completion_result_add(res, "test1"); // Should be ignored

	mu_assert_eq(rz_pvector_len(&res->options), 2, "Two unique options");
	mu_assert_streq(rz_pvector_at(&res->options, 0), "test1", "Option 0 check");
	mu_assert_streq(rz_pvector_at(&res->options, 1), "test2", "Option 1 check");

	rz_line_ns_completion_result_propose(res, "hello", "he", 2);
	mu_assert_eq(rz_pvector_len(&res->options), 3, "Three options after propose");
	char *opt2 = rz_pvector_at(&res->options, 2);
	mu_assert_notnull(opt2, "Option 2 should not be null");
	mu_assert_streq(opt2, "hello", "Option 2 check");

	rz_line_ns_completion_result_free(res);
	mu_end;
}

static bool test_line_layout(void) {
	if (sizeof(void *) != 8) {
		mu_end;
	}
	mu_assert_eq(sizeof(RzSelWidget), 32, "RzSelWidget");
	mu_assert_eq(rz_offsetof(RzSelWidget, complete_common), 28, "RzSelWidget.complete_common");
	mu_assert_eq(sizeof(RzLineHistory), 40, "RzLineHistory");
	mu_assert_eq(rz_offsetof(RzLineHistory, do_setup_match), 32, "RzLineHistory.do_setup_match");
	mu_assert_eq(sizeof(RzLineBuffer), 4104, "RzLineBuffer");
	mu_assert_eq(sizeof(RzLineHud), 16, "RzLineHud");
	mu_assert_eq(sizeof(RzLineCompletion), 96, "RzLineCompletion");
	mu_assert_eq(sizeof(RzLineNSCompletionResult), 88, "RzLineNSCompletionResult");
	mu_assert_eq(rz_offsetof(RzLine, buffer), 120, "RzLine.buffer");
	mu_assert_eq(rz_offsetof(RzLine, undo_vec), 4264, "RzLine.undo_vec");
	mu_assert_eq(rz_offsetof(RzLine, kill_ring_ptr), 4344, "RzLine.kill_ring_ptr");
	mu_assert_eq(rz_offsetof(RzLine, hud), 4432, "RzLine.hud");
	mu_assert_eq(sizeof(RzLine), 4464, "RzLine");
	mu_end;
}

static bool test_line_paste_overflow(void) {
	RzLine *line = line_setup();
	char *text = repeat('a', 3000);
	line->contents = text;
	// cut all, paste it twice: the second one doesn't fit
	mu_assert_notnull(line_type(line, "\x15\x19\x19\n"), "readline");
	assert_line(line, text, 3000, "only the first paste");
	line->contents = NULL;
	free(text);
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_paste_terminates(void) {
	RzLine *line = line_setup();
	RzLineHud hud = { .activate = 1, .vi = 1 };
	line->hud = &hud;
	line->clipboard = strdup("xy");
	memset(line->buffer.data, 'z', 20);
	line_set(line, "ab", 2);
	line_type(line, "p");
	line->hud = NULL;
	assert_line(line, "abxy", 4, "nothing of the old text is left");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_kill_ring(void) {
	RzLine *line = line_setup();
	line_type(line, "\x19\x1d\n");
	assert_line(line, "", 0, "rotation of an empty kill ring");
	// "two" replaces "three", what follows the cursor stays
	line_type(line, "two\x17three\x17()\x02\x19\x1d\n");
	assert_line(line, "(two)", 4, "text after the cursor is kept");
	line_type(line, "()\x02\x19\x1d\x1f\n");
	assert_line(line, "(two)", 4, "undo of the rotation");
	// killing nothing keeps the clipboard
	line_type(line, "foo\x17\x1b"
			"d\x15\x19\n");
	assert_line(line, "foo", 3, "clipboard is kept");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_backward_kill_word(void) {
	RzLine *line = line_setup();
	line_type(line, "foo bar\x1b"
			"b\x0f\n");
	assert_line(line, "bar", 0, "cursor at the start of a word");
	line_type(line, " foo\x0f\n");
	assert_line(line, " ", 1, "space before the word is kept");
	line_type(line, " foo\x17\n");
	assert_line(line, " ", 1, "space before the word is kept by ^W");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_undo_bounds(void) {
	RzLine *line = line_setup();
	char *text = repeat('a', 3000);
	line->contents = text;
	// the cut of the first line must not be undone in the second one
	mu_assert_null(line_type(line, "\x15\x04"), "^D without text");
	line_type(line, "\x1f\n");
	assert_line(line, text, 3000, "undo doesn't use entries of another line");
	line->contents = NULL;
	free(text);
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_undo_limit(void) {
	RzLine *line = line_setup();
	// "b" is the last entry, each "a" before it is one of its own
	RzStrBuf keys;
	rz_strbuf_init(&keys);
	for (int i = 0; i < RZ_LINE_UNDOSIZE; i++) {
		rz_strbuf_append(&keys, "a\x02");
	}
	// ^K at the end changes nothing, and must not drop the entries
	rz_strbuf_append(&keys, "b\x05\x0b\x1f\n");
	line_type(line, rz_strbuf_get(&keys));
	rz_strbuf_fini(&keys);
	char *text = repeat('a', RZ_LINE_UNDOSIZE);
	mu_assert_streq_free(rz_str_dup(line->buffer.data), text, "undo after a command without effect");
	free(text);
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_undo_utf8(void) {
	RzLine *line = line_setup();
	line_type(line, "a\xc3\xa9\x7f\x1f\n");
	assert_line(line, "a\xc3\xa9", 3, "undo of backspace");
	line_type(line, "a\xc3\xa9"
			"b\x02\x02\x04\x1f\n");
	assert_line(line, "a\xc3\xa9"
			  "b",
		3, "undo of delete");
	rz_cons_free(line->cons);
	mu_end;
}

static char *edited = NULL;

static char *editor(void *user, const char *str) {
	return rz_str_dup(edited);
}

static bool test_line_editor(void) {
	RzLine *line = line_setup();
	line->cb_editor = NULL;
	line_type(line, "abc\x18\x05\n");
	assert_line(line, "", 0, "no editor");
	line->cb_editor = editor;
	edited = "xyz";
	line_type(line, "abcd\x02\x02\x18\x05\n");
	assert_line(line, "xyz", 3, "text of the editor");
	line_type(line, "abcd\x02\x02\x18\x05\x1f\n");
	assert_line(line, "cd", 2, "undo of the editor");
	edited = repeat('a', 5000);
	line_type(line, "abcd\x02\x02\x18\x05\x06z\x0b\n");
	free(edited);
	assert_line(line, "cz", 2, "text of the editor is too long");
#if CHAR_MIN < 0
	// \xff is read like a timeout: an unknown alt key does not count as a key between ^X and ^E
	edited = "xyz";
	line_type(line, "abcd\x02\x02\x18\x1bq\xff\x05\n");
	assert_line(line, "xyz", 3, "unknown alt key before ^E");
	line_type(line, "abcd\x02\x02\x1b\x18\xff\x05\n");
	assert_line(line, "abcd", 4, "alt and ^X is not ^X");
#endif
	rz_cons_free(line->cons);
	mu_end;
}

static int clear_text(void *user, const char *str) {
	return strcmp(str, "abc");
}

static bool test_line_callback_clears(void) {
	RzLine *line = line_setup();
	const char keys[] = "abc\x0bx\n";
	rz_cons_readpush(line->cons, keys, strlen(keys));
	rz_line_readline_cb(line, clear_text, NULL);
	assert_line(line, "x", 1, "cursor follows the cleared text");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_cut_overlap(void) {
	RzLine *line = line_setup();
	line_type(line, "abcdefgh\x02\x02\x02\x02\x02\x18\n");
	assert_line(line, "defgh", 0, "^X removes the text before the cursor");
	line_vi(line, "abcdefgh", 3, "d0", 1);
	assert_line(line, "defgh", 0, "d0 removes the text before the cursor");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_contents(void) {
	RzLine *line = line_setup();
	line->contents = repeat('a', 5000);
	line_type(line, "b\n");
	mu_assert_eq(line->buffer.length, RZ_LINE_BUFSIZE - 1, "contents are truncated");
	mu_assert_eq(strlen(line->buffer.data), RZ_LINE_BUFSIZE - 1, "text is terminated");
	RZ_FREE(line->contents);
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_search(void) {
	RzLine *line = line_setup();
	rz_line_hist_add(line, "aaa");
	rz_line_hist_add(line, "aab");
	mu_assert_streq(line_type(line, "\x12z\x7f"
					"a\x12\n"),
		"aaa", "^R moves on after a text without match");
	mu_assert_streq(line_type(line, "\x12\x12\x07"), "", "cancelled search");
	mu_assert_streq(line_type(line, "\x12"
					"aa\n"),
		"aab", "next search starts at the newest entry");
	mu_assert_null(line_type(line, "\x12\x04"), "^D in a search");
	mu_assert_streq(line_type(line, "zz\n"), "zz", "next line is not a search");
	line->echo = false;
	mu_assert_streq(line_type(line, "\x12"
					"aa\n"),
		"aab", "search without echo");
	line->echo = true;
	char *text = repeat('b', 5000);
	rz_line_hist_add(line, text);
	line_type(line, "\x12"
			"b\x05\n");
	mu_assert_eq(line->buffer.length, RZ_LINE_BUFSIZE - 1, "long entry is truncated by ^E");
	line_type(line, "\x12"
			"b\x01\n");
	mu_assert_eq(line->buffer.length, RZ_LINE_BUFSIZE - 1, "long entry is truncated by ^A");
	line_type(line, "\x12"
			"b\n");
	mu_assert_eq(line->buffer.length, RZ_LINE_BUFSIZE - 1, "long entry is truncated by enter");
	free(text);
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_history(void) {
	RzLine *line = line_setup();
	rz_line_hist_add(line, "a");
	rz_line_hist_add(line, "b");
	rz_line_hist_add(line, "c");
	rz_line_hist_cmd_up(line);
	rz_line_hist_cmd_up(line);
	mu_assert_streq(line->buffer.data, "b", "second newest entry");
	char *file = rz_file_temp("line");
	mu_assert_true(rz_line_hist_save(line, file), "save");
	char *saved = rz_file_slurp(file, NULL);
	mu_assert_streq_free(saved, "a\nb\nc\n", "all entries are saved");
	// a directory below a file can't be created
	char *path = rz_str_newf("%s/sub/history", file);
	mu_assert_false(rz_line_hist_save(line, path), "save below a file");
	mu_assert_true(rz_str_endswith(path, "/sub/history"), "path is unchanged");
	free(path);
	rz_file_rm(file);
	free(file);
	mu_assert_true(rz_line_hist_save(line, "./line_history.tmp"), "path in read-only memory");
	rz_file_rm("line_history.tmp");
	line->sdbshell_hist = rz_list_newf(free);
	rz_list_append(line->sdbshell_hist, strdup("k=v"));
	line->sdbshell_hist_iter = rz_list_head(line->sdbshell_hist);
	rz_line_hist_free(line);
	mu_assert_null(line->sdbshell_hist_iter, "no iterator without its list");
	rz_cons_free(line->cons);
	mu_end;
}

static const char *completion = NULL;

static RzLineNSCompletionResult *completion_run(RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	RzLineNSCompletionResult *res = rz_line_ns_completion_result_new(0, buf->index, NULL);
	char *options = strdup(completion);
	RzList *list = rz_str_split_list(options, "|", 0);
	RzListIter *it;
	char *option;
	rz_list_foreach (list, it, option) {
		rz_line_ns_completion_result_add(res, option);
	}
	rz_list_free(list);
	free(options);
	return res;
}

static bool test_line_completion_bounds(void) {
	RzLine *line = line_setup();
	line->ns_completion.run = completion_run;
	char *text = repeat('a', 4000);
	char *option = repeat('a', 200);
	line_set(line, text, 2);
	completion = option;
	rz_line_autocomplete(line);
	free(option);
	assert_line(line, text, 2, "option doesn't fit");
	free(text);

	completion = "\xc3\xa9|\xc3\xa8";
	line_set(line, "", 0);
	rz_line_autocomplete(line);
	assert_line(line, "", 0, "no part of a character is inserted");
	rz_cons_free(line->cons);
	mu_end;
}

static int argc_completion = 0;
static const char *argv_completion[20];

static int old_completion_run(RzLineCompletion *completion, RzLineBuffer *buf, RzLinePromptType prompt_type, void *user) {
	rz_line_completion_set(completion, argc_completion, argv_completion);
	return 0;
}

static bool test_line_old_completion(void) {
	RzLine *line = line_setup();
	line->completion.run = old_completion_run;
	argc_completion = 1;
	argv_completion[0] = "px";
	line_set(line, "p foo", 1);
	rz_line_autocomplete(line);
	assert_line(line, "px foo", 6, "the arguments are kept");
	line_set(line, "pd", 1);
	rz_line_autocomplete(line);
	assert_line(line, "px d", 4, "text after the cursor is kept");

	char *text = repeat('a', 5000);
	argv_completion[0] = text;
	line_set(line, "a", 1);
	rz_line_autocomplete(line);
	assert_line(line, "a", 1, "option doesn't fit");

	argc_completion = 2;
	char *text2 = strdup(text);
	text2[4500] = 'b';
	argv_completion[1] = text2;
	rz_line_autocomplete(line);
	assert_line(line, "a", 1, "common prefix doesn't fit");
	free(text2);
	free(text);

	text = repeat('a', 3000);
	text[2998] = ' ';
	argc_completion = 1;
	argv_completion[0] = "ab";
	line_set(line, text, 3000);
	rz_line_autocomplete(line);
	mu_assert_eq(line->buffer.length, 3002, "a long line can be completed");
	free(text);

	argc_completion = 2;
	argv_completion[0] = "\xc3\xa9";
	argv_completion[1] = "\xc3\xa8";
	line_set(line, "x", 0);
	rz_line_autocomplete(line);
	assert_line(line, "x", 0, "no part of a character is inserted");

	line->buffer.length = line->buffer.index = 0;
	argv_completion[0] = "foa";
	argv_completion[1] = "fob";
	line_type(line, "foo\t\x1f"
			"\n");
	assert_line(line, "foo", 3, "undo of a completion which shortens the text");
	rz_cons_free(line->cons);
	mu_end;
}

static int resized = 0;

static void on_resize(void *user) {
	resized++;
}

static bool test_line_selection_widget(void) {
	RzLine *line = line_setup();
	// upwards, which doesn't ask the terminal for the position of the cursor
	line->prompt_type = RZ_LINE_PROMPT_OFFSET;
	line_type(line, "a\t\n");
	assert_line(line, "a", 1, "nothing to complete");

	line->completion.run = old_completion_run;
	line->cons->event_resize = on_resize;
	line->cons->event_data = &resized;
	argc_completion = 3;
	argv_completion[0] = "one";
	argv_completion[1] = "two";
	argv_completion[2] = "three";
	// open, select the second one, take it, and accept the line
	line_type(line, "o\t\x1b[A\n\n");
	assert_line(line, "two", 3, "selected option");
	mu_assert_eq(resized, 1, "the screen was restored");
	line_type(line, "o foobarbaz\t\n\n");
	assert_line(line, "o one", 5, "selected argument");
	mu_assert_null(line->sel_widget, "no widget after the input");

	char *text = repeat('a', 4094);
	text[4000] = ' ';
	char *option = repeat('b', 300);
	argc_completion = 2;
	argv_completion[0] = "x";
	argv_completion[1] = option;
	line->contents = text;
	line_type(line, "\t\x1b[A\n\n");
	mu_assert_eq(line->buffer.length, RZ_LINE_BUFSIZE - 1, "option is truncated");
	line->contents = NULL;
	free(text);
	free(option);
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_vi_bounds(void) {
	RzLine *line = line_setup();
	line_vi(line, "", 0, "wWeEix", 6);
	assert_line(line, "", 0, "motions without text");
	line_vi(line, "ab", 2, "rx", 1);
	assert_line(line, "ab", 2, "nothing to replace");
	line_vi(line, "ab", 0, "99999999999999999999x", 1);
	assert_line(line, "", 0, "large count");
	line_vi(line, "abc abc", 7, "bb", 2);
	assert_line(line, "abc abc", 0, "backwards");
	line_vi(line, "abc abc", 7, "BB", 2);
	assert_line(line, "abc abc", 0, "backwards over spaces");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_vi_words(void) {
	RzLine *line = line_setup();
	line_vi(line, "foo.bar x", 5, "diW", 1);
	assert_line(line, " x", 0, "diW");
	line_vi(line, "foo.bar x", 5, "diw", 1);
	assert_line(line, "foo. x", 4, "diw");
	line_vi(line, "foo bar", 4, "diw", 1);
	assert_line(line, "foo ", 4, "diw at the start of the last word");
	line_vi(line, "a b c d", 0, "3diw", 1);
	assert_line(line, " d", 0, "diw with a count reads its keys once");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_vi_utf8(void) {
	RzLine *line = line_setup();
	line_vi(line, "a\xc3\xa9"
		      "b",
		3, "D", 1);
	assert_line(line, "a\xc3\xa9", 1, "D moves to the last character");
	line_vi(line, "ab\xc3\xa9", 0, "w", 1);
	assert_line(line, "ab\xc3\xa9", 2, "w at the last word");
	line_vi(line, "ab\xc3\xa9 cd\xc3\xa9 e", 0, "e", 1);
	mu_assert_eq(line->buffer.index, 2, "e");
	line_vi(line, "ab\xc3\xa9 cd\xc3\xa9 e", 0, "2e", 1);
	mu_assert_eq(line->buffer.index, 7, "e at the end of a word");
	line_vi(line, "ab\xc3\xa9 cd\xc3\xa9 e", 0, "2E", 1);
	mu_assert_eq(line->buffer.index, 7, "E at the end of a word");
	line_vi(line, "a\xc3\xa9"
		      "b",
		1, "r\xc3\xa8", 1);
	assert_line(line, "a\xc3\xa8"
			  "b",
		1, "r replaces a character");
	// control + left: one position before the space
	line_type(line, "a\xc3\xa9 b\x1b[1;5Dx\n");
	assert_line(line, "ax\xc3\xa9 b", 2, "previous word");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_vi_insert(void) {
#if CHAR_MIN < 0
	// \xff is read like a timeout, which ends the escape key
	RzLine *line = line_setup();
	line->enable_vi_mode = true;
	mu_assert_streq(line_type(line, "foo\x1b\xff"
					"bix\n"),
		"xfoo", "the line is kept in vi mode");
	mu_assert_streq(line_type(line, "foo\x1b\xff\x03"), "", "^C in vi mode");
	RzLineHud hud = { .activate = 1, .vi = 1 };
	line->hud = &hud;
	line_type(line, "A");
	mu_assert_false(hud.vi, "A leaves the vi mode of the HUD");
	line->hud = NULL;
	rz_cons_free(line->cons);
#endif
	mu_end;
}

static bool test_line_vi_prompt(void) {
	RzLine *line = line_setup();
	line->enable_vi_mode = true;
	rz_line_set_prompt(line, "\x1b[31m\xc3\xa9\\>\x1b[0m ");
	line_type(line, "\x1b\xff"
			"i\x1b\xff"
			"i\n");
	char *prompt = rz_line_get_prompt(line);
	mu_assert_streq_free(prompt, "\xc3\xa9\\> ", "only the color is removed from the prompt");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_change_case(void) {
	RzLine *line = line_setup();
	line_type(line, "foo bar\x01\x1b"
			"u\n");
	assert_line(line, "FOO bar", 3, "uppercase");
	line_type(line, "foo BAR 1x\x01\x1b"
			"2\x1b"
			"c\n");
	assert_line(line, "Foo Bar 1x", 7, "capitalize two words");
	line_type(line, "FOO BAR\x01\x1b-\x1b"
			"l\n");
	assert_line(line, "foo BAR", 0, "lowercase without moving");
	line_type(line, "foo bar\x01\x1b"
			"2\x1b"
			"u\x1f\n");
	assert_line(line, "foo bar", 7, "undo");

	char *locale = strdup(setlocale(LC_CTYPE, NULL));
	if (setlocale(LC_CTYPE, "C.UTF-8")) {
		line_type(line, "\xc4\xb1 abc\x01\x1b"
				"u\n");
		assert_line(line, "I abc", 1, "shorter uppercase letter");
		line_type(line, "\xc5\x89 abc\x01\x1b"
				"u\n");
		assert_line(line, "\xca\xbcN abc", 3, "longer uppercase letter");
	}
	setlocale(LC_CTYPE, locale);
	free(locale);

	line->contents = "\x80\x80\x80 abc def";
	line_type(line, "\x01\x1b"
			"u\n");
	assert_line(line, "\x80\x80\x80 ABC def", 7, "invalid bytes");
	line->contents = NULL;
	rz_cons_free(line->cons);
	mu_end;
}

static void on_break(void *user) {
	(*(int *)user)++;
}

static bool test_line_alt_key(void) {
	RzLine *line = line_setup();
	int breaks = 0;
	line->cons->intr = rz_interrupt_new();
	rz_interrupt_break_push(line->cons->intr, on_break, &breaks);
	const int size = rz_stack_size(line->cons->intr->break_stack);
#if CHAR_MIN < 0
	line_type(line, "a\x1bq\xff"
			"b\n");
	assert_line(line, "ab", 2, "unknown key");
#endif
	line_vi(line, "ab", 0, "l", 1);
	mu_assert_eq(rz_stack_size(line->cons->intr->break_stack), size, "handlers of the caller are kept");
	rz_interrupt_break_pop(line->cons->intr);
	rz_interrupt_free(line->cons->intr);
	line->cons->intr = NULL;
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_ctrl_arrows(void) {
	RzLine *line = line_setup();
	line_type(line, "foo bar\x1b[1;5Dx\n");
	mu_assert_streq(line->buffer.data, "foxo bar", "ctrl and left");
	line_type(line, " foo\x1b[1;5Dx\n");
	mu_assert_streq(line->buffer.data, "x foo", "ctrl and left in the first word behind a space");
	line_type(line, "foo bar\x01\x1b[1;5Cx\x1b[1;5Cy\n");
	mu_assert_streq(line->buffer.data, "foo xbary", "ctrl and right");
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_mouse_wheel(void) {
	RzLine *line = line_setup();
	RzLineHud hud = { .activate = 1, .current_entry_n = 2 };
	line->hud = &hud;
	line_type(line, "\x1b[97;1;1M");
	mu_assert_eq(hud.top_entry_n, 1, "down");
	line_type(line, "\x1b[97;1;1M");
	mu_assert_eq(hud.top_entry_n, 1, "down at the last entry");
	line_type(line, "\x1b[96;1;1M");
	mu_assert_eq(hud.top_entry_n, 0, "up from the last entry");
	line->hud = NULL;
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_incomplete_utf8(void) {
	RzLine *line = line_setup();
	// the byte 0xff can't be part of a character, the last one must not be completed with an old byte
	mu_assert_null(line_type(line, "\xc3\xa9"
				       "\xc3\xff"
				       "\n"),
		"invalid input");
	mu_assert_streq(line->buffer.data, "\xc3\xa9", "only the complete character");
	rz_cons_free(line->cons);
	mu_end;
}

#if __UNIX__
static bool test_line_narrow_terminal(void) {
	RzLine *line = line_setup();
	line->cons->force_columns = 5;
	char *file = rz_file_temp("line");
	fflush(stdout);
	const int out = dup(STDOUT_FILENO);
	const int fd = open(file, O_RDWR | O_CREAT | O_TRUNC, 0600);
	dup2(fd, STDOUT_FILENO);
	line_type(line, "abc\n");
	fflush(stdout);
	dup2(out, STDOUT_FILENO);
	close(out);
	close(fd);
	size_t size = 0;
	char *text = rz_file_slurp(file, &size);
	rz_file_rm(file);
	free(file);
	mu_assert_notnull(text, "output");
	mu_assert_true(size < 200, "only the text is printed if the prompt needs the whole width");
	mu_assert_notnull(strstr(text, "\r> a\r> < c"), "one character before the cursor");
	free(text);
	rz_cons_free(line->cons);
	mu_end;
}

static bool test_line_eof(void) {
	RzLine *line = line_setup();
	mu_assert_null(line_type(line, "abc"), "end of input");
	mu_assert_null(line_type(line, "\x1b[9"), "end of input in a mouse event");
	line->enable_vi_mode = true;
	mu_assert_null(line_type(line, "abc\x1b"), "end of input in vi mode");
	line->enable_vi_mode = false;
	rz_cons_free(line->cons);
	mu_end;
}
#endif

bool all_tests() {
#if __UNIX__
	// the end of the input is reached after the keys of each test
	if (!freopen("/dev/null", "r", stdin)) {
		return true;
	}
#endif
	mu_run_test(test_line_layout);
	mu_run_test(test_line_nocompletion);
	mu_run_test(test_line_onecompletion);
	mu_run_test(test_line_multicompletion);
	mu_run_test(test_line_kill_word);
	mu_run_test(test_line_undo);
	mu_run_test(test_line_misc);
	mu_run_test(test_line_ns_completion);
	mu_run_test(test_line_paste_overflow);
	mu_run_test(test_line_paste_terminates);
	mu_run_test(test_line_kill_ring);
	mu_run_test(test_line_backward_kill_word);
	mu_run_test(test_line_undo_bounds);
	mu_run_test(test_line_undo_limit);
	mu_run_test(test_line_undo_utf8);
	mu_run_test(test_line_editor);
	mu_run_test(test_line_callback_clears);
	mu_run_test(test_line_cut_overlap);
	mu_run_test(test_line_contents);
	mu_run_test(test_line_search);
	mu_run_test(test_line_history);
	mu_run_test(test_line_completion_bounds);
	mu_run_test(test_line_old_completion);
	mu_run_test(test_line_selection_widget);
	mu_run_test(test_line_vi_bounds);
	mu_run_test(test_line_vi_words);
	mu_run_test(test_line_vi_utf8);
	mu_run_test(test_line_vi_insert);
	mu_run_test(test_line_vi_prompt);
	mu_run_test(test_line_change_case);
	mu_run_test(test_line_alt_key);
	mu_run_test(test_line_ctrl_arrows);
	mu_run_test(test_line_mouse_wheel);
	mu_run_test(test_line_incomplete_utf8);
#if __UNIX__
	mu_run_test(test_line_narrow_terminal);
	mu_run_test(test_line_eof);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
