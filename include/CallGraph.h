#ifndef _CALL_GRAPH_H
#define _CALL_GRAPH_H

#include "Analyzer.h"
#include "Common.h"
#include <vector>

using namespace llvm;


class CallGraphPass : public IterativeModulePass{
private:
    std::map<std::string, std::set<std::string>> StructIDNameMap;
    std::map<Value*, Value*> GVChildParentMap; //GlobalVariableAnalysis
    std::map<std::pair<Value*,Value*>, int> GVChildParentOffsetMap;
    DenseMap<size_t, FuncSet> MLTypeFuncMap;
    std::map<size_t, std::string> ReferMap;
    

    std::map<std::string, StrSet> FirstMap;
    std::map<std::string, StrSet> SecondMap;
    std::map<std::string, StrSet> ThirdMap;
    std::map<std::string, StrSet> FourthMap;
    std::map<std::string, StrSet> FifthMap;
    std::map<std::string, StrSet> SixthMap;
    std::map<std::string, StrSet> SeventhMap;

    std::map<GlobalVariable*, FuncSet> GVFuncMap;
    std::map<std::pair<GlobalVariable*,Function*>, std::string> GVFuncTypeMap;
    std::map<Instruction*, std::map<unsigned, Instruction*>> InstHierarchy;
    std::map<std::string, std::set<std::string>> TypeRelationshipMap;

    std::set<size_t> UnsupportedSet;
    std::set<std::string> EscapingSet;
    std::set<AllocaInst*> ArgAllocaSet;
    std::map<Value*, std::string> DerivedClassMap;
    DenseMap<size_t, FuncSet> TargetLookupMap;
    std::map<std::string, StrSet> NewTypeRelationshipMap;
    std::map<size_t, StrSet> MatchedTyMap;

    std::map<std::string, StrSet> FriendTyMap;
private:
    std::string GetStructIdentity(StructType* STy);
    std::string SingleType2String (Type *Ty);
    bool IsCompositeType(Type *Ty);
    std::string StructNameTrim(std::string sName);
    std::size_t FindEndOfStruct(std::string structstr); 
    std::string FirstLayerTrim(std::string fName);
    void GlobalVariableAnalysis(GlobalVariable *GV, Constant *Ini);
    void GVTypeFunctionRecord(GlobalVariable *GV, Function *F, Value *v, std::string FTyName);
    void UpdateMLTypeFuncMap(std::string type, Function* F);
    void IterativeGlobalVariable(GlobalVariable *GVouter, GlobalVariable *GVinner, Value *v);
    bool isClassType(std::string SrcTyName);
    std::string GenClassTyName(std::string SrcTyName);
    std::string StripClassType(std::string classTy); 
    list<std::string> MLTypeName2List(std::string MLTypeName);
    bool IsCompoundInst(Instruction *I);
    std::string GenerateMLTypeName(Value *VO, std::string MLTypeName);
    void UnfoldCompoundInst(Instruction *I);
    void MemCpyInstAnalysis(Instruction *I);
    bool IsGeneralPointer(Type *Ty);
    Value* NextLayerTypeExtraction(Value *v);
    std::string GEPInstAnalysis(GetElementPtrInst *GEPI);
    void UpdateRelationshipMap(std::string CType, std::string FType);
    bool IsUnsupportedTypeStr(std::string TyStr);
    bool HasSubString(std::string str, std::string substr);
    bool IsCompositeTypeStr(std::string TyStr); 
    void StoreInstAnalysis(StoreInst *SI);
    std::string CastInstAnalysis(CastInst *CI);
    bool IsUnsupportedType(Type *Ty);
    void SelectInstAnalysis(SelectInst *SI);
    void CallInstAnalysis(CallInst *CallI);
    std::string FunctionCastAnalysis(Function *F, CastInst *CastI); 
    bool FindCalleesWithSMLTA(CallInst *CI, FuncSet &FS);
    void ExhaustiveSearch4FriendTypes(std::string Search4Type);
    StrSet UpgradeTypeRelationshipMap(std::string key, bool first);
    bool IsEscapingType(std::string TypeName); 
    StrSet TypeSetMerge(StrSet S1, StrSet S2); 
    bool IsValidType(std::string ft);
    StrSet UpdateCumuTySet(StrSet CumuTySet, int map, std::string LayerType);
    StrSet LookupTypeRecordMap(std::string t, int map);
    bool LayerMatch(std::string s1, std::string s2);
    StrSet AddFuzzyTypeAndCopySet(StrSet CumuSet);
    StrSet CoverAll(StrSet CumuTySet, int map);
    FuncSet FSMerge(FuncSet FS1, FuncSet FS2);
public:
    CallGraphPass(GlobalContext *Ctx_)
	: IterativeModulePass(Ctx_, "CallGraph") { }

    	virtual bool doInitialization(Module *M);
		virtual bool doFinalization(llvm::Module *);
		virtual bool runOnModule(llvm::Module *M);
};

#endif