/* Read by C and by the assembler. */
#ifndef NAMES_H
#define NAMES_H
#ifdef __ASSEMBLER__
#define FUNCTION(name) .globl name; .type name, %function; name
#define END(name) .size name, . - name
#else
#error "for the assembler alone"
#endif
#define FIRST 7
#endif
