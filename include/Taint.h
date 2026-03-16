#ifndef _TAINT_H
#define _TAINT_H

#include <llvm/Pass.h>
#include "llvm/IR/Instruction.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/Support/Debug.h"
#include <llvm/IR/Module.h>
#include "llvm/IR/Function.h"
#include "llvm/Support/raw_ostream.h"  
#include "llvm/IR/InstrTypes.h" 
#include "llvm/IR/BasicBlock.h" 
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/LoopPass.h"
#include <map> 
#include <set>
#include <algorithm>
#include <vector> 
#include <utility>
#include <iostream>
#include <fstream>
#include <bits/stdc++.h>
#include "llvm/IR/CFG.h" 
#include "llvm/Transforms/Utils/BasicBlockUtils.h" 
#include "llvm/IR/IRBuilder.h"
#include "Analyzer.h"
#include "Common.h"
#include "llvm/Analysis/CallGraph.h"  
#include <vector>
#include "llvm/IR/Dominators.h"
#include "FieldSensitiveAlias.h"
#include "ReleaseWrapper.h"
#include "DereferenceAnalysis.h"
#include "NullReturn.h"

using namespace llvm;


// Free点信息结构
struct FreePointInfo {
    CallInst *FreeCall;
    Value *FreedPointer;
    Function *ContainingFunc;
    BasicBlock *ContainingBB;
    Instruction *TriggerInst; // Changed from CFGNode
    std::string FreeType;
    std::vector<int> FieldPath;
    
    FreePointInfo(CallInst *CI, Value *Ptr, Function *F, BasicBlock *BB,
                  Instruction *Inst, std::string Type)
        : FreeCall(CI), FreedPointer(Ptr), ContainingFunc(F), ContainingBB(BB),
          TriggerInst(Inst), FreeType(Type) {}
};

struct TaintPathNode {
    Instruction *Inst;
    Value *Val;
    BasicBlock *BB;
    Function *Func;
    std::string Description;
    
    TaintPathNode(Instruction *I, Value *V, const std::string &Desc) 
        : Inst(I), Val(V), BB(I ? I->getParent() : nullptr), Func(I ? I->getFunction() : nullptr), Description(Desc) {}
};

struct TaintState {

    Value *TaintedValue;
    vector<int> FieldPath;
    Instruction *SourceInst;
    std::string TaintType;
    int PropagationDepth;

    std::set<Value*> NullPtrs;
    std::set<Value*> TaintedMem;
    std::vector<CallInst*> CallStack;


    std::vector<TaintPathNode> PathHistory;


    void addPathNode(Instruction *I, const std::string &Desc) {
        if (I) PathHistory.emplace_back(I, TaintedValue, Desc);
    }
    
};

class TaintPass : public IterativeModulePass {
private:
    static constexpr int MAX_PROPAGATION_DEPTH = 15;

    std::vector<FreePointInfo> AllFreePoints;
    std::set<BasicBlock*> ErrorHandlingBlocks;
    bool CurrentFreePointUAFFound = false;


    ReleaseWrapperAnalyzer RWAnalyzer;
    DereferenceAnalyzer DerefAnalyzer;
    PotentialNullReturnAnalyzer NRAnalyzer;
    const FreePointInfo *CurrentFreePoint = nullptr;




public:
    TaintPass(GlobalContext *Ctx_) 
    : IterativeModulePass(Ctx_, "Taint")
    , RWAnalyzer(Ctx)
    ,DerefAnalyzer(Ctx)
    ,NRAnalyzer(Ctx)
    {

    }

public:
    enum AnalysisMode { MODE_UAF, MODE_NPD };
    AnalysisMode CurrentMode = MODE_NPD; 


private:
    virtual bool doInitialization(Module *M);
    virtual bool doFinalization(llvm::Module *);
    virtual bool runOnModule(llvm::Module *M);
    bool InterproceduralErrorAnalysis(Function *F);
    void PropagateErrorTaintOnCFG(Module *M);
    void IdentifyAllFreePoints(Module *M);
    void IdentifyErrorHandlingPaths(Function *F);
    bool DetermineErrorBranch(Instruction *Validation);
    void FindDirectFreePoints(BasicBlock *BB, std::vector<FreePointInfo> &FreePoints);
    void FindReleaseWrapperFreePoints(BasicBlock *BB, 
                                             std::vector<FreePointInfo> &FreePoints);
    void FindExternalFreePoints(BasicBlock *BB, std::vector<FreePointInfo> &FreePoints);
    void IdentifyNPDSources(Module *M);
    void AnalyzeIndividualFreePoint(const FreePointInfo &FreePoint);
    vector<int> ExtractFieldPathFromFreePoint(const FreePointInfo &FreePoint);
    void TaintPass::PropagateFromFreePointWithFieldSensitivity(
    const FreePointInfo &FreePoint,
    const TaintState &InitialTaint);
    void TaintPass::PropagateToSuccessorWithFieldSensitivity(
    Instruction *CurrentInst, 
    BasicBlock *CurrentBB,
    const TaintState &CurrentTaint,
    std::queue<std::pair<Instruction*, TaintState>> &WorkList);
    AliasContext* GetOrBuildFunctionAlias(Function *F);
    Instruction* TaintPass::ProcessInstructionsInRange(
    Instruction *Start, 
    BasicBlock::iterator EndIt,
    TaintState &Taint, 
    AliasContext *aliasCtx, 
    const FreePointInfo &FreePoint);
    void CheckNPD(Instruction *I, Value *Ptr, const TaintState &Taint, AliasContext *aliasCtx);
    bool IsAliased(Value *V1, Value *V2, AliasContext *aliasCtx);
    void ReportUAFForFreePoint(const std::string &UseType, Instruction *UseInst, 
                                     const TaintState &Taint);
    bool IsFieldAccessMatching(Value *AccessPtr, const TaintState &Taint, 
                                      AliasContext *aliasCtx);

    bool IsStoreToFreedMemory(StoreInst *SI, const TaintState &Taint, 
                                     AliasContext *aliasCtx);
    bool PointsTo(Value *Ptr, Value *Val, AliasContext *ctx);
    void CheckCallInstWithDerefSummary(
    CallInst *CI, 
    const TaintState &Taint,
    AliasContext *aliasCtx);

    void CheckCallWithCallee(
    CallInst *CI,
    Function *Callee,
    const TaintState &Taint,
    AliasContext *aliasCtx);

    std::vector<int> ComputeRelativeFieldPath(
    const std::vector<int> &basePath,
    const std::vector<int> &fullPath,
    const std::vector<int> &taintPath);

    std::vector<int> MergeFieldPaths(const std::vector<int> &prefix, 
                                            const std::vector<int> &suffix);
    bool IsDangerousFunction(StringRef FuncName);

    bool ShouldPrunePath(BasicBlock *From, BasicBlock *To, const TaintState &Taint);
    void PropagateToCallee(
    CallInst *CallSite,
    Function *Callee,
    const TaintState &CurrentTaint,
    std::queue<std::pair<Instruction*, TaintState>> &WorkList);
    void PropagateFromCallee(
    BasicBlock *CalleeExitBB,
    const TaintState &CurrentTaint,
    std::queue<std::pair<Instruction*, TaintState>> &WorkList);
    void PrintFreePointStatistics();

};

#endif