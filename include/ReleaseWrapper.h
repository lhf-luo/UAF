#ifndef _RELEASE_WRAPPER_H
#define _RELEASE_WRAPPER_H

#include <llvm/IR/Instruction.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Function.h>
#include <llvm/Support/raw_ostream.h>
#include <map>
#include <set>
#include <vector>
#include <iostream>
#include <list>
#include <string>
#include <sstream>

#include "Common.h"
#include "FieldSensitiveAlias.h"
#include "Analyzer.h"


struct ReleaseSummary {
    CallInst *ReleaseCall;
    int FuncArgId;
    std::string PathHash; // "0|1" style
    bool IsNullified;
    bool IsErrorPath;
    bool is_refcount_release; // kfsChecker specific

    mutable bool _CacheValid = false;
    mutable std::vector<int> _FieldAccessPathCache;

    ReleaseSummary(CallInst *RC, int argId, std::string path, bool nullified, bool errorPath = false)
    : ReleaseCall(RC), FuncArgId(argId), PathHash(path), IsNullified(nullified), 
      IsErrorPath(errorPath), is_refcount_release(false) {}
    
    std::string getFieldAccessString() const {
        return PathHash;
    }

    //over
    const std::vector<int>& getFieldPath() const{
        if (_CacheValid) return _FieldAccessPathCache;
        _FieldAccessPathCache.clear();
        if (PathHash.empty()) {
            _CacheValid = true;
            return _FieldAccessPathCache;
        }

        std::stringstream ss(PathHash);
        std::string segment;

        while (std::getline(ss, segment, '|')) {
            try {
                if (segment == "*") {
                    _FieldAccessPathCache.push_back(-1);
                } else if (segment == "?") {
                    _FieldAccessPathCache.push_back(99);
                } else {
                    _FieldAccessPathCache.push_back(std::stoi(segment));
                }
            } catch (...) {
                // If parsing fails (e.g. non-int char), treat as wildcard or ignore?
                // kfsChecker uses chars which map to ints.
                // Our port uses std::to_string(idx) + "|".
                // So stoi should work.
            }
        }
        _CacheValid = true;
        return _FieldAccessPathCache;
    }
};

class ReleaseWrapperAnalysisResult {
public:
    std::set<Function*> ReleaseWrapperFuncs;
    std::map<std::string, std::map<int, std::vector<ReleaseSummary*>>> GlobalReleaseTransitMap;
    std::map<std::string, std::set<CallInst*>> GlobalAnalyzedAllocFuncMap;
    std::map<std::string, std::map<CallInst*, std::set<int>>> GlobalAnalyzedReleaseFuncMap;

    

    public:
    void clear(){

        ReleaseWrapperFuncs.clear();
        GlobalAnalyzedReleaseFuncMap.clear();
        GlobalAnalyzedAllocFuncMap.clear();
        
        for (auto& funcEntry : GlobalReleaseTransitMap) {
            for (auto& argEntry : funcEntry.second) {
                for (ReleaseSummary* rs : argEntry.second) {
                    delete rs;
                }
            }
        }
        GlobalReleaseTransitMap.clear();

    }

    bool isReleaseWrapper(Function *F) const {
        return ReleaseWrapperFuncs.count(F) > 0;
    }

private:
    
};

class ReleaseWrapperAnalyzer {

private:
    void identifyAllocFuncs(Function* F);
    void identifyAllocRange(Function* F, CallInst* alloc_cai);
    bool checkAllocValueReturnToCaller(CallInst* CI);
    bool checkSingleLineCall(Function* F);
    void identifyReleaseFuncs(Function* F);
    void identifyReleaseRange(Function* F, CallInst* free_cai, unsigned free_id, std::vector<std::string> downstream_paths);
    void checkFreedValueComesFromArg(CallInst* free_cai, unsigned arg_id, 
                                 std::map<int, std::string>& arg_access_map, 
                                 AliasContext* LocalAliasCtx = nullptr,
                                 std::set<Value*>* alloc_values = nullptr);
    void getFollowingPaths(Instruction* start, std::map<Instruction*, std::vector<BasicBlock*>>& paths_map, bool forward, GlobalContext* Ctx);
    bool getAliasNodeAccessArr(AliasContext* aCtx, AliasNode* start,
    AliasNode* end, string& access_hash);
    void getContainerOfArgs(Function* F, unsigned arg_id, std::map<std::string, Value*>& container_map, AliasContext* LocalAliasCtx);
    bool checkIfOverwrite(CallInst* free_cai, unsigned free_id, GlobalContext* Ctx, AliasContext* LocalAliasCtx=nullptr);
    void normalizeAccessHash(string& access_hash);
    bool checkExisitRefcountRelease(Function* F);
    

public:
    GlobalContext *Ctx;
    ReleaseWrapperAnalysisResult Result;

    std::map<Function*, AliasContext*> FunctionAliasCache;

    ReleaseWrapperAnalyzer(GlobalContext *Ctx_) : Ctx(Ctx_) {}
    ~ReleaseWrapperAnalyzer() {
        for (auto &Entry : FunctionAliasCache) {
            delete Entry.second;
        }
    }
    void run(Module *M);
    AliasContext* GetOrBuildFunctionAlias(Function* F);
};

#endif