#include "dag_batch.h"
#include "dag_plus_opts.h"

/* One line of a batch file (-f), as dig 9.20 runs it. Every line starts from all the options given on the command
 * line (dig clones its default lookup; transport, display, EDNS, TSIG, @server, ...); the options on the line
 * override them, except +[no]tcp / +[no]vc, which dig ignores on batch lines. -p, -4, -6 and -b are not the line's
 * but the run's (dag_apply_run_options()): they stay for the lines after it, and those of the first line hold for
 * the command line's queries too, as do its -y and -k (on a later line these two do nothing). A line may hold several queries
 * (name / type / class tuples, split like the command line) or none (an empty line queries ". NS", the default
 * query). The first query of the file prints the full banner, the first query of each later line only the
 * "; <<>> dag <<>>" line, further queries on a line none. Lines run in this process, so +keepopen keeps the
 * connection open across lines. */
static int run_batch_line_args(const query_spec_t *spec, int argc, char **argv, int line_num, bool first) {
    int n = 1;
    for (int k = 1; k < argc; k++) {
        if (strcmp(argv[k], "+tcp") == 0 || strcmp(argv[k], "+notcp") == 0 ||
            strcmp(argv[k], "+vc") == 0 || strcmp(argv[k], "+novc") == 0)
            continue;
        argv[n++] = argv[k];
    }
    argv[n] = NULL;
    argc = n;

    arg_slice_t queries[MAX_DAG_QUERIES];
    int global_end = 1;
    int query_count = split_query_tuples(argc, argv, queries, &global_end);
    if (query_count < 0) {
        fprintf(stderr, "warning: failed to parse batch line %d\n", line_num);
        return 1;
    }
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
    int last_rc = 0;
    if (parse_arg_slice(1, global_end, argc, argv, &line_spec) < 0) {
        fprintf(stderr, "warning: failed to parse batch line %d\n", line_num);
        free_query_opts(&line_spec.qo);
        return 1;
    }
    bool closed = line_spec.type_class_closed;
    for (int q = 0; q < query_count; q++) {
        query_spec_t local_spec = line_spec;
        local_spec.type_class_closed = closed;
        deep_copy_query_opts(&local_spec.qo, &line_spec.qo);
        if (q > 0) {
            local_spec.qo.cmd_banner_style = CMD_BANNER_NONE;
            /* a type or class before the line's first name is that name's only (dig: on a batch line it does not go into the default lookup) */
            local_spec.qtype_s = spec->qtype_s;
            local_spec.qtype_given = spec->qtype_given;
            local_spec.qo.qclass = spec->qo.qclass;
            local_spec.qclass_given = spec->qclass_given;
        }
        if (queries[q].start == queries[q].end) local_spec.qtype_s = NULL;   /* no name: ". NS", as in dig */
        int rc;
        const int parsed = queries[q].start < queries[q].end ? parse_arg_slice(queries[q].start, queries[q].end, argc, argv, &local_spec) : 0;
        closed = local_spec.type_class_closed;
        if (parsed < 0) {
            fprintf(stderr, "warning: failed to parse batch line %d\n", line_num);
            rc = 1;
        } else {
            rc = execute_query_spec(&local_spec);
            finish_query_tuple(&local_spec);
        }
        last_rc = dag_exit_after(last_rc, rc);
        free_query_opts(&local_spec.qo);
    }
    free_query_opts(&line_spec.qo);
    return last_rc;
}

/* What a line says for the run: a value dig cannot read and -4 against -6 end the batch here (the status is returned, 0 otherwise), and the run options go
 * into *run.  The first line is read before anything is asked, so its options hold for the command line's queries too */
static int batch_line_options(query_spec_t *run, int argc, char **argv, int line_num, bool first) {
    const int bad_value = dag_check_values(argc, argv, dag_arg_consume_count);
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

/* The line in dig's spelling of the +options (+v = +vc, +sh... see dag_plus_opts.h): the full names are what the code above and the parser read. */
static int run_batch_line(const query_spec_t *run, int argc, char **argv, int line_num, bool first) {
    char **av = malloc(((size_t)argc + 1) * sizeof(*av));
    if (!av) return 1;
    for (int i = 0; i <= argc; i++) av[i] = argv[i];
    char *pool = dag_canon_plus_argv(argc, av, dag_arg_consume_count);
    int rc = 1;
    if (!dag_tls_line_ok(argc, av)) fprintf(stderr, "warning: failed to parse batch line %d\n", line_num);
    else if (dag_servers_ok(argc, av, run, true)) rc = run_batch_line_args(run, argc, av, line_num, first);
    free(pool);
    free(av);
    return rc;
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
        while (tok && argc < 63) {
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
 * failure stays. */
int execute_batch_spec(const query_spec_t *spec, int (*cmdline)(void *ctx, const query_spec_t *run), void *ctx) {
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
    char *argv[64];
    int line_num = 0;
    int last_rc = 0;
    for (bool first = true; ; first = false) {
        const int argc = next_batch_line(bf, line, sizeof(line), argv, &line_num, first);
        const int stop = argc ? batch_line_options(&run, argc, argv, line_num, first) : 0;
        if (stop) {   /* (dig: a usage error is 10; after fatal() an earlier failure's status stays) */
            if (stop == 10 || last_rc == 0) last_rc = stop;
            break;
        }
        if (first && cmdline) last_rc = cmdline(ctx, &run);
        if (!argc) break;
        last_rc = dag_exit_after(last_rc, run_batch_line(&run, argc, argv, line_num, first && !cmdline));
    }
    free_query_opts(&run.qo);
    fclose(bf);
    return last_rc;
}
