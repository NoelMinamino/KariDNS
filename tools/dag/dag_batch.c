#include "dag_batch.h"
#include "dag_plus_opts.h"

/* One line of a batch file (-f), as dig 9.20 runs it. Every line starts from all the options given on the command
 * line (dig clones its default lookup; transport, display, EDNS, TSIG, @server, ...); the options on the line
 * override them, except +[no]tcp / +[no]vc, which dig ignores on batch lines. -p, -4, -6 and -b are not the line's
 * but the run's (dag_apply_run_options()): they stay for the lines after it, and those of the first line hold for
 * the command line's queries too, as do its -y and -k (on a later line these two do nothing). All queries of a line are read before the first of them is asked, and one that cannot be read keeps the
 * whole line back. A line may hold several queries
 * (name / type / class tuples, split like the command line) or none (an empty line queries ". NS", the default
 * query). The first query of the file prints the full banner, the first query of each later line only the
 * "; <<>> dag <<>>" line, further queries on a line none. Lines run in this process, so +keepopen keeps the
 * connection open across lines. */
typedef struct {
    int argc;
    char **av;                      /* the line in dig's spelling of the +options (+v = +vc, +sh... see dag_plus_opts.h): the full names are what the code and the parser read */
    char *pool;
    dag_parsed_query_t *queries;    /* what read_batch_line() made of the line */
    int count;                      /* 0: nothing to ask */
} batch_line_t;

enum { LINE_READ = 0, LINE_BAD, LINE_NO_SERVER };

static void free_batch_line(batch_line_t *l) {
    for (int q = 0; q < l->count; q++) free_query_opts(&l->queries[q].spec.qo);
    free(l->queries);
    free(l->pool);
    free(l->av);
    memset(l, 0, sizeof(*l));
}

static bool canon_batch_line(batch_line_t *l, int argc, char **argv) {
    l->av = malloc(((size_t)argc + 1) * sizeof(*l->av));
    if (!l->av) return false;
    for (int i = 0; i <= argc; i++) l->av[i] = argv[i];
    l->argc = argc;
    l->pool = dag_canon_plus_argv(argc, l->av, dag_arg_consume_count);
    return true;
}

/* Reads the queries of a line.  after_cmdline: the first line of the file when the command line has a query: without a name it asks nothing (dig takes its run options and
 * nothing else), else a line without a name asks ". NS" */
static int parse_batch_line(const query_spec_t *spec, batch_line_t *l, bool first, bool after_cmdline) {
    char **argv = l->av;
    int argc = l->argc, n = 1;
    for (int k = 1; k < argc; k++) {
        if (strcmp(argv[k], "+tcp") == 0 || strcmp(argv[k], "+notcp") == 0 ||
            strcmp(argv[k], "+vc") == 0 || strcmp(argv[k], "+novc") == 0)
            continue;
        argv[n++] = argv[k];
    }
    argv[n] = NULL;
    argc = n;

    arg_slice_t queries[DAG_BATCH_WORDS];
    int global_end = 1;
    int query_count = split_query_tuples(argc, argv, queries, &global_end);
    const bool nothing = query_count == 0 && after_cmdline;
    if (query_count == 0) { /* no name: the default query */
        queries[0].start = queries[0].end = 0;
        query_count = 1;
    }

    query_spec_t line_spec = *spec;
    deep_copy_query_opts(&line_spec.qo, &spec->qo);
    line_spec.batch_file = NULL;
    line_spec.own_line = true;
    line_spec.type_class_closed = false;   /* (-t, -c: to the end of their own line) */
    if (!first) line_spec.qo.cmd_banner_style = CMD_BANNER_LINE;
    prescan_always_global_options(argc, argv, &line_spec);
    int rc = parse_arg_slice(1, global_end, argc, argv, &line_spec) < 0 ? LINE_BAD : LINE_READ;
    if (rc == LINE_READ && !nothing) {
        l->queries = calloc((size_t)query_count, sizeof(*l->queries));
        if (!l->queries) { fprintf(stderr, "dag: out of memory\n"); rc = LINE_BAD; }
    }
    bool closed = line_spec.type_class_closed;
    for (int q = 0; rc == LINE_READ && !nothing && q < query_count; q++) {
        dag_parsed_query_t *p = &l->queries[q];
        p->spec = line_spec;
        p->spec.type_class_closed = closed;
        deep_copy_query_opts(&p->spec.qo, &line_spec.qo);
        l->count = q + 1;
        if (q > 0) {
            p->spec.qo.cmd_banner_style = CMD_BANNER_NONE;
            /* a type or class before the line's first name, and the TCP that type asks for, are that name's only (dig: on a batch line they do not go into the
             * default lookup) */
            p->spec.qtype_s = spec->qtype_s;
            p->spec.qtype_given = spec->qtype_given;
            p->spec.qo.qclass = spec->qo.qclass;
            p->spec.qclass_given = spec->qclass_given;
            if (line_spec.tcp_by_type) p->spec.tcp_mode = spec->tcp_mode, p->spec.tcp_by_type = spec->tcp_by_type;
        }
        if (queries[q].start == queries[q].end) p->spec.qtype_s = NULL;   /* no name: ". NS", as in dig */
        else if (parse_arg_slice(queries[q].start, queries[q].end, argc, argv, &p->spec) < 0) rc = LINE_BAD;
        closed = p->spec.type_class_closed;
        p->break_count = g_break_count;
        memcpy(p->breaks, g_breaks, sizeof(p->breaks));
    }
    free_query_opts(&line_spec.qo);
    return rc;
}

/* LINE_READ: l->queries holds what is to be asked; else nothing of the line goes out (the message is printed) */
static int read_batch_line(const query_spec_t *run, batch_line_t *l, int line_num, bool first, bool after_cmdline) {
    int rc = LINE_BAD;
    if (dag_tls_line_ok(l->argc, l->av)) {
        if (!dag_servers_ok(l->argc, l->av, run, true)) return LINE_NO_SERVER;
        rc = parse_batch_line(run, l, first, after_cmdline);
    }
    if (rc == LINE_BAD) fprintf(stderr, "warning: failed to parse batch line %d\n", line_num);
    return rc;
}

static int ask_batch_line(batch_line_t *l) {
    int last_rc = 0;
    for (int q = 0; q < l->count; q++) {
        dag_parsed_query_t *p = &l->queries[q];
        g_break_count = p->break_count;
        memcpy(g_breaks, p->breaks, sizeof(p->breaks));
        const int rc = execute_query_spec(&p->spec);
        finish_query_tuple(&p->spec);
        last_rc = dag_exit_after(last_rc, rc);
    }
    return last_rc;
}

/* What a line says for the run: a value dig cannot read and -4 against -6 end the batch here (the status is returned, -1: a usage error, 0 otherwise), and the run options go
 * into *run.  The first line is read before anything is asked, so its options hold for the command line's queries too */
static int batch_line_options(query_spec_t *run, int argc, char **argv, int line_num, bool first) {
    int bad_value = dag_check_values(argc, argv, dag_arg_consume_count);
    if (!bad_value) bad_value = dag_check_run_args(argc, argv);
    if (bad_value) return bad_value;
    if (dag_apply_run_options(argc, argv, run, first, true) < 0) return 1;
    for (int i = 1; !first && i < argc; ) {
        const int n = dag_arg_consume_count(argc, argv, i);
        if (n == 2 && (strcmp(argv[i], "-y") == 0 || strcmp(argv[i], "-k") == 0))
            fprintf(stderr, "dag: %s on line %d of the batch file has no effect, as in dig: give it on the command line or on the first line\n", argv[i], line_num);
        i += n > 0 ? n : 1;
    }
    return 0;
}

/* The next line that is a query, split into argv (into line); 0 at the end of the file.  Like dig, lines starting with '#', ';' or a line end are skipped
 * only before the first query; later lines are always queries (dig reads them without that check), e.g. "; note" queries ";." and "note.". */
static int next_batch_line(FILE *bf, char *line, size_t line_cap, char **argv, int *line_num, bool first) {
    while (fgets(line, (int)line_cap, bf)) {
        (*line_num)++;
        if (first && (line[0] == '#' || line[0] == ';' || line[0] == '\n' || line[0] == '\r')) continue;

        int argc = 0;
        argv[argc++] = "dag";
        char *tok = strtok(line, " \t\r\n");
        while (tok && argc < DAG_BATCH_WORDS - 1) {
            argv[argc++] = tok;
            tok = strtok(NULL, " \t\r\n");
        }
        argv[argc] = NULL;

        bool has_cli_only_opt = false;
        for (int k = 1; k < argc; k++) {
            if (strcmp(argv[k], "-h") == 0 || strcmp(argv[k], "--help") == 0 ||
                strcmp(argv[k], "-v") == 0 || strcmp(argv[k], "--version") == 0) {
                fprintf(stderr, "warning: batch line %d ignores CLI-only option '%s'\n", *line_num, argv[k]);
                has_cli_only_opt = true;
                break;
            }
        }
        if (!has_cli_only_opt) return argc;
    }
    return 0;
}

/* Runs cmdline (the command line's queries, NULL when it has none) and then the lines of the file.  Returns the exit status as dig does (dag_exit_after(), as
 * for several queries on the command line): 9 if the last query could not reach a server or its answer was cut, 0 after a later one that did, and any other
 * failure stays.  As dig, which reads the first line before it asks anything: a command line or first line that cannot be read, and nothing goes out. */
int execute_batch_spec(const query_spec_t *spec, const dag_cmdline_t *cmdline) {
    if (!spec->batch_file) return 0;
    FILE *bf = fopen(spec->batch_file, "r");
    if (!bf) {
        fprintf(stderr, "error: could not open batch file '%s': %s\n", spec->batch_file, strerror(errno));
        return 8;
    }
    query_spec_t run = *spec;   /* what the lines start from */
    deep_copy_query_opts(&run.qo, &spec->qo);
    run.batch_file = NULL;
    char line[1024];
    char *argv[DAG_BATCH_WORDS];
    int line_num = 0;
    int last_rc = 0;
    batch_line_t l = {0};
    for (bool first = true; ; first = false) {
        free_batch_line(&l);
        const int argc = next_batch_line(bf, line, sizeof(line), argv, &line_num, first);
        if (argc && !canon_batch_line(&l, argc, argv)) { last_rc = 1; break; }
        const int stop = argc ? batch_line_options(&run, l.argc, l.av, line_num, first) : 0;
        if (stop) {   /* (dig: a usage error of a +option is 10, of -y 1; after fatal() an earlier failure's status stays) */
            if (stop == -1) last_rc = 1;
            else if (stop == 10 || last_rc == 0) last_rc = stop;
            break;
        }
        const bool with_cmdline = first && cmdline;
        if (with_cmdline && cmdline->read(cmdline->ctx, &run) < 0) { last_rc = 1; break; }
        const int read = argc ? read_batch_line(&run, &l, line_num, first && !cmdline, with_cmdline) : LINE_READ;
        if (with_cmdline) {
            if (read == LINE_BAD) { last_rc = 1; break; }
            last_rc = cmdline->ask(cmdline->ctx);
        }
        if (!argc) break;
        if (read != LINE_READ) last_rc = dag_exit_after(last_rc, 1);
        else if (l.count) last_rc = dag_exit_after(last_rc, ask_batch_line(&l));
    }
    free_batch_line(&l);
    free_query_opts(&run.qo);
    fclose(bf);
    return last_rc;
}
