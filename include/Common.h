#ifndef _COMMON_H_
#define _COMMON_H_
#include <llvm/IR/Module.h>
#include <llvm/Analysis/TargetLibraryInfo.h>
#include <llvm/ADT/Triple.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/IR/DebugInfo.h>

#include <unistd.h>
#include <z3.h>
#include <bitset>
#include <chrono>

using namespace llvm;
using namespace std;


#define OP llvm::errs()

size_t stringHash(std::string str);
void printInstruction(llvm::Instruction *I);
size_t typeHash(Type *Ty);

#endif