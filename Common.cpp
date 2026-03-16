#include <llvm/IR/InlineAsm.h>
#include <llvm/IR/InstIterator.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Operator.h>
#include <fstream>
#include <regex>
#include "include/Common.h"
#include "llvm/Support/raw_ostream.h"



size_t stringHash(std::string str){
	std::hash<std::string> str_hash;
	return str_hash(str);
}


void printInstruction(llvm::Instruction *I) {
    if (I) {
		I->print(llvm::errs());
		llvm::errs()<<"\n";
	}
    else llvm::errs() << "null instruction\n";
}

size_t typeHash(Type *Ty) {
	hash<string> str_hash;
	string sig;

	raw_string_ostream rso(sig);
	Ty->print(rso);
	string ty_str = rso.str();
	string::iterator end_pos = remove(ty_str.begin(), ty_str.end(), ' ');
	ty_str.erase(end_pos, ty_str.end());

	return str_hash(ty_str);
}