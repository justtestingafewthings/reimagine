#ifndef REIMAGINE_CLI_H
#define REIMAGINE_CLI_H

/* Run the command line; the result is the process exit status. */
int cli_main(int argc, char **argv);
void cli_usage(const char *program);

#endif
