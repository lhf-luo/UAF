#ifndef _ANALYZER_GLOBAL_H
#define _ANALYZER_GLOBAL_H

#include <llvm/IR/DebugInfo.h>
#include <llvm/IR/Module.h>
#include <llvm/Pass.h>
#include <llvm/IR/Instructions.h>
#include <llvm/ADT/DenseMap.h>
#include <llvm/ADT/SmallPtrSet.h>
#include <llvm/ADT/StringExtras.h>
#include <llvm/Support/Path.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Analysis/AliasAnalysis.h>
#include "llvm/Support/CommandLine.h"
#include <map>
#include <unordered_map>
#include <set>
#include <unordered_set>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include "Common.h"

using namespace llvm;



typedef std::vector< std::pair<llvm::Module*, llvm::StringRef> > ModuleList;
typedef std::unordered_map<llvm::Module*, llvm::StringRef> ModuleNameMap;
typedef llvm::SmallPtrSet<llvm::CallInst*, 8> CallInstSet;
// The set of all functions.
typedef llvm::SmallPtrSet<llvm::Function*, 8> FuncSet;
typedef std::set<std::string> StrSet;

typedef DenseMap<Function*, CallInstSet> CallerMap;
typedef DenseMap<CallInst *, FuncSet> CalleeMap;

struct GlobalContext {


	GlobalContext() {
		// Initialize statistucs.
		NumFunctions = 0;
		NumFirstLayerTypeCalls = 0;
		NumSecondLayerTypeCalls = 0;
		NumIndirectCallTargets = 0;
		NoTargetCalls = 0; 		// Number of indirect calls which have no target
		ZerotTargetCalls = 0;		// [1,2) 2^0 ~ 2^1
		OnetTargetCalls = 0;		// [2,4) 2^1 ~
		TwotTargetCalls = 0;		// [4,8) 2^2 ~
		ThreetTargetCalls = 0;		// [8,16) 2^3 ~
		FourtTargetCalls = 0;		// [16,32) 2^4 ~
		FivetTargetCalls = 0;		// [32,64) 2^5 ~
		SixtTargetCalls = 0;		// [64,128) 2^6 ~
		SeventTargetCalls = 0;		// [128,256) 2^7 ~
		EighttTargetCalls = 0;		// [256,...) 2^8 ~
	}

	unsigned NumFunctions;
	unsigned NumFirstLayerTypeCalls;
	unsigned NumSecondLayerTypeCalls;
	unsigned NumIndirectCallTargets;
	unsigned NoTargetCalls;
	unsigned ZerotTargetCalls;
	unsigned OnetTargetCalls;
	unsigned TwotTargetCalls;
	unsigned ThreetTargetCalls;
	unsigned FourtTargetCalls;
	unsigned FivetTargetCalls;
	unsigned SixtTargetCalls;
	unsigned SeventTargetCalls;
	unsigned EighttTargetCalls;
	unsigned NumThreeLayerType;


    ModuleList Modules;
	ModuleNameMap ModuleMaps;
	FuncSet AddressTakenFuncs; //Functions whose addresses are taken.
	map<uint64_t, Function*> GlobalFuncMap;

	// Map a callsite to all potential callee functions.
	CalleeMap Callees;

	// Map a function to all potential caller instructions.
	CallerMap Callers;

	set<CallInst *> CallSet;

	std::vector<CallInst *>IndirectCallInsts;

	FuncSet CalleeFuncSet;


	//tain.cpp
	std::map<std::string, int> FreeArgMap;  
	std::set<std::string> FreeSensitiveFuncs; 
	std::set<std::string> AllocFuncs;
	set<string> DebugFuncs;
	std::map<std::string, std::vector<CallInst*>> GlobalAllocTransitMap;
	std::set<std::string> SingleLineCallAllocFuncs;
	std::set<std::string> RefcountDecFuncs;
	FuncSet ErrorReturnFuncs;
};


class IterativeModulePass : public ModulePass{
	char PassID;
protected:
	GlobalContext *Ctx;
	const char * ID;
public:
	IterativeModulePass(GlobalContext *Ctx_, const char *ID_)
		: ModulePass(PassID), Ctx(Ctx_), ID(ID_) { }

	// Run on each module before iterative pass.
	virtual bool doInitialization(Module *M)
		{ return true; }

	// Run on each module after iterative pass.
	virtual bool doFinalization(llvm::Module *M)
		{ return true; }

	// Iterative pass.
	virtual bool runOnModule(llvm::Module *M)
		{ return false; }
	
	bool runOnModule(llvm::Module &M)
		{ return false; }

	virtual void run(ModuleList &modules);
};

#endif